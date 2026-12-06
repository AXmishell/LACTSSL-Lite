package service

import (
	"crypto/sha256"
	"encoding/base64"
	"strconv"
	"strings"
	"sync"
	"time"

	dnsprovider "lactssl/internal/acme/client"
	"lactssl/internal/i18n"
	"lactssl/internal/model"
)

// routedDNSProvider 把单个 DNS provider 拆成按域名路由的组合 provider。
// 一张证书可以包含多个域名，每个域名在 Present 时选择各自的 DNS 账户，
// CleanUp 则按 Present 时记录的结果回到原账户清理。
type routedDNSProvider struct {
	mu         sync.Mutex
	routes     map[string]model.DNSRoute
	providers  map[int64]dnsprovider.Provider
	used       map[string]int64
	recordUsed map[string]int64
	// 记录跟踪回调：写入前登记、清理成功/失败后更新清理表。
	// 回调可能为空（测试直接构造结构体），调用方必须判空；
	// 回调只访问存储，不会获取 p.mu，避免与 provider 操作互相等待。
	onPresented     func(accountID int64, record dnsprovider.Record)
	onCleaned       func(record dnsprovider.Record)
	onCleanupFailed func(accountID int64, record dnsprovider.Record, err error)
}

var _ dnsprovider.RecordWriter = (*routedDNSProvider)(nil)

func newRoutedDNSProvider(routes []model.DNSRoute, accounts map[int64]*model.DNSAccount) (*routedDNSProvider, func(), error) {
	if len(routes) == 0 {
		return nil, func() {}, i18n.E("service.acme.dns_account_required")
	}
	routesByDomain := make(map[string]model.DNSRoute, len(routes))
	for _, route := range routes {
		domain := canonicalCertificateDomain(route.Domain)
		if domain == "" || route.DNSAccountID <= 0 {
			return nil, func() {}, i18n.E("service.acme.dns_route_invalid", "domain", route.Domain)
		}
		if existing, ok := routesByDomain[domain]; ok && existing.DNSAccountID != route.DNSAccountID {
			return nil, func() {}, i18n.E("service.acme.dns_route_conflict",
				"domain", domain,
				"accounts", formatAccountIDs([]int64{existing.DNSAccountID, route.DNSAccountID}))
		}
		route.Domain = domain
		routesByDomain[domain] = route
	}

	providers := make(map[int64]dnsprovider.Provider)
	undos := make([]func(), 0, len(accounts))
	undoAll := func() {
		for index := len(undos) - 1; index >= 0; index-- {
			undos[index]()
		}
	}
	for _, accountID := range DNSRouteAccountIDs(routes) {
		account := accounts[accountID]
		if account == nil {
			undoAll()
			return nil, func() {}, i18n.E("service.acme.dns_account_not_found", "id", accountID)
		}
		provider, undo, err := newDNSProvider(account.Provider, account.Config)
		if err != nil {
			undoAll()
			return nil, func() {}, err
		}
		providers[accountID] = provider
		undos = append(undos, undo)
	}
	return &routedDNSProvider{
		routes:     routesByDomain,
		providers:  providers,
		used:       make(map[string]int64),
		recordUsed: make(map[string]int64),
	}, undoAll, nil
}

// routeByDomainExact 只按显式路由表匹配，不启用单账户兜底。
func (p *routedDNSProvider) routeByDomainExact(domain string) (model.DNSRoute, bool) {
	canonical := canonicalCertificateDomain(domain)
	if canonical == "" {
		return model.DNSRoute{}, false
	}
	route, ok := p.routes[canonical]
	return route, ok
}

func (p *routedDNSProvider) routeFor(domain string) (model.DNSRoute, bool) {
	canonical := canonicalCertificateDomain(domain)
	if route, ok := p.routeByDomainExact(domain); ok {
		return route, true
	}
	// 兼容只有一个账户的调用方：未显式路由的域名全部走该账户。
	if len(p.providers) == 1 {
		for accountID := range p.providers {
			return model.DNSRoute{Domain: canonical, DNSAccountID: accountID}, true
		}
	}
	return model.DNSRoute{}, false
}

func (p *routedDNSProvider) Present(domain, token, keyAuth string) error {
	route, ok := p.routeFor(domain)
	if !ok {
		return i18n.E("service.acme.dns_route_not_found", "domain", domain)
	}
	provider := p.providers[route.DNSAccountID]
	if provider == nil {
		return i18n.E("service.acme.dns_account_not_found", "id", route.DNSAccountID)
	}
	if err := provider.Present(domain, token, keyAuth); err != nil {
		return err
	}
	p.mu.Lock()
	p.used[dnsRouteKey(domain, token)] = route.DNSAccountID
	p.mu.Unlock()
	return nil
}

func (p *routedDNSProvider) CleanUp(domain, token, keyAuth string) error {
	key := dnsRouteKey(domain, token)
	p.mu.Lock()
	accountID, recorded := p.used[key]
	p.mu.Unlock()

	route, ok := p.routeFor(domain)
	if recorded {
		if existing, found := p.routes[canonicalCertificateDomain(domain)]; found {
			route = existing
		}
		route.DNSAccountID = accountID
		ok = true
	}
	if !ok {
		return i18n.E("service.acme.dns_route_not_found", "domain", domain)
	}
	provider := p.providers[route.DNSAccountID]
	if provider == nil {
		return i18n.E("service.acme.dns_account_not_found", "id", route.DNSAccountID)
	}
	err := provider.CleanUp(domain, token, keyAuth)
	p.mu.Lock()
	delete(p.used, key)
	p.mu.Unlock()
	return err
}

// PresentRecord 按记录域名（或记录名的最长后缀）选择账户并写入任意记录。
func (p *routedDNSProvider) PresentRecord(record dnsprovider.Record) error {
	route, ok := p.routeForRecord(record)
	if !ok {
		return i18n.E("service.acme.dns_route_not_found", "domain", dnsRecordLabel(record))
	}
	provider := p.providers[route.DNSAccountID]
	if provider == nil {
		return i18n.E("service.acme.dns_account_not_found", "id", route.DNSAccountID)
	}
	// 未显式提供 Domain/Zone 时用匹配到的路由补全，插件脚本依赖 ctx.domain
	// 查找托管区域；记录清理使用 Name/Type/Value 作为键，不受此补全影响。
	if strings.TrimSpace(record.Domain) == "" {
		record.Domain = route.Domain
	}
	if strings.TrimSpace(record.Zone) == "" {
		record.Zone = route.Zone
	}
	// 回调登记必须在真正写入前完成。旧 Provider 路径先做能力校验，
	// 不支持的 CNAME/非标准记录不会留下“已登记但未写入”的清理行。
	writer, ok := provider.(dnsprovider.RecordWriter)
	if ok {
		p.notifyPresented(route.DNSAccountID, record)
		if err := writer.PresentRecord(record); err != nil {
			return err
		}
	} else {
		// 未声明任意记录能力的插件只允许标准 DNS-01 TXT 记录走旧 Provider 路径。
		if strings.EqualFold(strings.TrimSpace(record.Type), "CNAME") {
			return dnsprovider.ErrCNAMENotSupported
		}
		if !isStandardDNS01Record(record) {
			return dnsprovider.ErrRecordUnsupported
		}
		p.notifyPresented(route.DNSAccountID, record)
		if err := provider.Present(record.Domain, record.Token, record.KeyAuth); err != nil {
			return err
		}
	}
	p.mu.Lock()
	if p.recordUsed == nil {
		p.recordUsed = make(map[string]int64)
	}
	p.recordUsed[dnsRecordKey(record)] = route.DNSAccountID
	p.mu.Unlock()
	return nil
}

// CleanUpRecord 清理任意记录，优先回到 PresentRecord 时使用的账户。
func (p *routedDNSProvider) CleanUpRecord(record dnsprovider.Record) error {
	key := dnsRecordKey(record)
	p.mu.Lock()
	accountID, recorded := p.recordUsed[key]
	p.mu.Unlock()

	var (
		provider dnsprovider.Provider
		route    model.DNSRoute
		// cleanedAccountID 是回调上报的账户：优先使用 Present 时记录的账户。
		cleanedAccountID int64
	)
	if recorded {
		provider = p.providers[accountID]
		if provider == nil {
			err := i18n.E("service.acme.dns_account_not_found", "id", accountID)
			p.notifyCleanupFailed(accountID, record, err)
			return err
		}
		cleanedAccountID = accountID
		if found, ok := p.routeByDomainExact(record.Domain); ok {
			route = found
		}
	} else {
		found, ok := p.routeForRecord(record)
		if !ok {
			err := i18n.E("service.acme.dns_route_not_found", "domain", dnsRecordLabel(record))
			p.notifyCleanupFailed(0, record, err)
			return err
		}
		route = found
		provider = p.providers[route.DNSAccountID]
		if provider == nil {
			err := i18n.E("service.acme.dns_account_not_found", "id", route.DNSAccountID)
			p.notifyCleanupFailed(route.DNSAccountID, record, err)
			return err
		}
		cleanedAccountID = route.DNSAccountID
	}
	if strings.TrimSpace(record.Zone) == "" {
		record.Zone = route.Zone
	}
	var err error
	if writer, ok := provider.(dnsprovider.RecordWriter); ok {
		err = writer.CleanUpRecord(record)
	} else if strings.EqualFold(strings.TrimSpace(record.Type), "CNAME") {
		err = dnsprovider.ErrCNAMENotSupported
	} else if !isStandardDNS01Record(record) {
		err = dnsprovider.ErrRecordUnsupported
	} else {
		err = provider.CleanUp(record.Domain, record.Token, record.KeyAuth)
	}
	if recorded {
		p.mu.Lock()
		delete(p.recordUsed, key)
		p.mu.Unlock()
	}
	// 回调在 p.mu 释放后调用，只访问清理表，不会与 provider 操作互相等待。
	if err == nil {
		if p.onCleaned != nil {
			p.onCleaned(record)
		}
	} else {
		p.notifyCleanupFailed(cleanedAccountID, record, err)
	}
	return err
}

// notifyPresented 在记录真正写入前通知跟踪回调。
func (p *routedDNSProvider) notifyPresented(accountID int64, record dnsprovider.Record) {
	if p.onPresented != nil {
		p.onPresented(accountID, record)
	}
}

// notifyCleanupFailed 在记录清理失败后通知跟踪回调。
func (p *routedDNSProvider) notifyCleanupFailed(accountID int64, record dnsprovider.Record, err error) {
	if p.onCleanupFailed != nil {
		p.onCleanupFailed(accountID, record, err)
	}
}

// isStandardDNS01Record 判断记录是否是标准 ACME DNS-01 的 TXT 记录。
// 只有这类记录允许回退到未声明 record-write-v1 的旧 Provider。
func isStandardDNS01Record(record dnsprovider.Record) bool {
	if !strings.EqualFold(strings.TrimSpace(record.Type), "TXT") ||
		strings.TrimSpace(record.Token) == "" ||
		strings.TrimSpace(record.KeyAuth) == "" {
		return false
	}
	domain := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(record.Domain)), "*.")
	domain = strings.TrimSuffix(domain, ".")
	name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(record.Name), "."))
	if name != "_acme-challenge."+domain {
		return false
	}
	sum := sha256.Sum256([]byte(record.KeyAuth))
	return record.Value == base64.RawURLEncoding.EncodeToString(sum[:])
}

// routeForRecord 优先按 record.Domain 精确匹配；未命中时用记录名的最长
// 后缀路由匹配，最后才回退到单账户模式。
func (p *routedDNSProvider) routeForRecord(record dnsprovider.Record) (model.DNSRoute, bool) {
	if strings.TrimSpace(record.Domain) != "" {
		if route, ok := p.routeByDomainExact(record.Domain); ok {
			return route, true
		}
	}
	name := normalizeRecordName(record.Name)
	if name != "" {
		var best model.DNSRoute
		bestLen := -1
		for domain, route := range p.routes {
			if name != domain && !strings.HasSuffix(name, "."+domain) {
				continue
			}
			if len(domain) > bestLen {
				best = route
				bestLen = len(domain)
			}
		}
		if bestLen >= 0 {
			return best, true
		}
	}
	if len(p.providers) == 1 {
		for accountID := range p.providers {
			return model.DNSRoute{DNSAccountID: accountID}, true
		}
	}
	return model.DNSRoute{}, false
}

// Timeout 取所有账户 provider 中最长的传播等待时间，避免多账户证书被较短超时提前打断。
func (p *routedDNSProvider) Timeout() (time.Duration, time.Duration) {
	timeout, interval := 180*time.Second, 2*time.Second
	for _, provider := range p.providers {
		timed, ok := provider.(dnsprovider.ProviderTimeout)
		if !ok {
			continue
		}
		providerTimeout, providerInterval := timed.Timeout()
		if providerTimeout > timeout {
			timeout = providerTimeout
		}
		if providerInterval > 0 && (interval <= 0 || providerInterval < interval) {
			interval = providerInterval
		}
	}
	return timeout, interval
}

func dnsRouteKey(domain, token string) string {
	return canonicalCertificateDomain(domain) + "\x00" + token
}

// normalizeRecordName 去掉首尾空白与尾点并转小写，保留下划线等记录名标签。
func normalizeRecordName(name string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
}

func dnsRecordKey(record dnsprovider.Record) string {
	// 记录名在同一时刻唯一标识一条记录；不把 Domain 放进键，避免 Present
	// 补全路由域名后 CleanUp 用原始空 Domain 找不到已记录的账户。
	return strings.Join([]string{
		normalizeRecordName(record.Name),
		strings.ToUpper(strings.TrimSpace(record.Type)),
		record.Value,
	}, "\x00")
}

func dnsRecordLabel(record dnsprovider.Record) string {
	if strings.TrimSpace(record.Domain) != "" {
		return record.Domain
	}
	return record.Name
}

// resolveACMEDNSRoutes 把请求转换为按域名路由与所需账户集合。
// DNSRoutes 优先；只传 DNSAccount 的旧调用方会为整张证书生成同账户路由。
func (m *Manager) resolveACMEDNSRoutes(req ACMERequest) ([]model.DNSRoute, map[int64]*model.DNSAccount, error) {
	routes := req.DNSRoutes
	if len(routes) == 0 {
		if req.DNSAccount == nil {
			return nil, nil, i18n.E("service.acme.dns_account_required")
		}
		var err error
		routes, err = ExplicitDNSRoutesForDomains(req.Domains, req.DNSAccount.ID)
		if err != nil {
			return nil, nil, err
		}
	}
	accounts := make(map[int64]*model.DNSAccount)
	if req.DNSAccount != nil {
		accounts[req.DNSAccount.ID] = req.DNSAccount
	}
	for _, accountID := range DNSRouteAccountIDs(routes) {
		if accounts[accountID] != nil {
			continue
		}
		account, err := m.Store.GetDNSAccount(accountID)
		if err != nil {
			return nil, nil, i18n.E("service.acme.dns_account_not_found", "id", accountID)
		}
		accounts[accountID] = account
	}
	return routes, accounts, nil
}

// resolveTaskDNSRoutes 为本次签发的域名集合确定 DNS 路由。
// 优先使用任务保存的按域名快照；目标流程 Beta 运行时发现的新域名再按绑定补全。
func (m *Manager) resolveTaskDNSRoutes(task *model.Task, cfg model.PipelineConfig, domains []string) ([]model.DNSRoute, error) {
	if task == nil || len(domains) == 0 {
		return nil, i18n.E("task.error.domains_empty")
	}
	explicitID := cfg.DNSAccountID
	if explicitID == 0 && len(task.DNSRoutes) == 0 {
		explicitID = task.DNSAccountID
	}
	if explicitID > 0 {
		return ExplicitDNSRoutesForDomains(domains, explicitID)
	}

	snapshot := make(map[string]model.DNSRoute, len(task.DNSRoutes))
	for _, route := range task.DNSRoutes {
		domain := canonicalCertificateDomain(route.Domain)
		if domain == "" || route.DNSAccountID <= 0 {
			continue
		}
		if existing, ok := snapshot[domain]; ok && existing.DNSAccountID != route.DNSAccountID {
			return nil, i18n.E("service.acme.dns_route_conflict",
				"domain", domain,
				"accounts", formatAccountIDs([]int64{existing.DNSAccountID, route.DNSAccountID}))
		}
		route.Domain = domain
		snapshot[domain] = route
	}

	routes := make([]model.DNSRoute, 0, len(domains))
	missing := make([]string, 0)
	seen := make(map[string]bool, len(domains))
	for _, raw := range domains {
		domain := canonicalCertificateDomain(raw)
		if domain == "" {
			return nil, i18n.E("task.error.domain_invalid", "domain", raw)
		}
		if seen[domain] {
			continue
		}
		seen[domain] = true
		if route, ok := snapshot[domain]; ok {
			routes = append(routes, route)
			continue
		}
		if task.DNSAccountID > 0 {
			routes = append(routes, model.DNSRoute{
				Domain:       domain,
				DNSAccountID: task.DNSAccountID,
				ResolvedBy:   "explicit",
			})
			continue
		}
		missing = append(missing, domain)
	}
	if len(missing) > 0 {
		bindings, err := m.Store.ListEnabledDNSZoneBindings()
		if err != nil {
			return nil, err
		}
		resolved, err := ResolveDNSRoutesForDomains(missing, bindings)
		if err != nil {
			return nil, err
		}
		routes = append(routes, resolved...)
	}
	if len(routes) == 0 {
		return nil, i18n.E("task.error.dns_account_required")
	}
	return routes, nil
}

// lockDNSAccounts 按账户 ID 升序获取 dnsLocks，避免多账户并发时出现死锁。
func (m *Manager) lockDNSAccounts(accountIDs []int64) func() {
	unlocks := make([]func(), 0, len(accountIDs))
	for _, accountID := range accountIDs {
		if accountID <= 0 {
			continue
		}
		unlocks = append(unlocks, m.dnsLocks.Lock(strconv.FormatInt(accountID, 10)))
	}
	return func() {
		for index := len(unlocks) - 1; index >= 0; index-- {
			unlocks[index]()
		}
	}
}

func formatAccountIDs(ids []int64) string {
	parts := make([]string, 0, len(ids))
	for _, id := range ids {
		parts = append(parts, strconv.FormatInt(id, 10))
	}
	return strings.Join(parts, ", ")
}

// keyedLocks 为不同 DNS 账户提供独立互斥锁，避免全局串行化。
type keyedLocks struct {
	mu    sync.Mutex
	locks map[string]*sync.Mutex
}

func (k *keyedLocks) Lock(key string) func() {
	k.mu.Lock()
	if k.locks == nil {
		k.locks = make(map[string]*sync.Mutex)
	}
	lock := k.locks[key]
	if lock == nil {
		lock = &sync.Mutex{}
		k.locks[key] = lock
	}
	k.mu.Unlock()
	lock.Lock()
	return lock.Unlock
}
