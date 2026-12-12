package api

import (
	"maps"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"

	"lactssl/internal/i18n"
	"lactssl/internal/model"
	"lactssl/internal/service"
)

func parseID(c *gin.Context) (int64, bool) {
	id, err := strconv.ParseInt(c.Param("id"), 10, 64)
	if err != nil || id <= 0 {
		failKey(c, http.StatusBadRequest, "api.error.invalid_id")
		return 0, false
	}
	return id, true
}

func validateFields(fields []service.FieldDef, config map[string]string, current i18n.Locale) error {
	for _, f := range fields {
		if !f.VisibleIn(fields, config) {
			continue
		}
		if f.Required && strings.TrimSpace(config[f.Key]) == "" {
			return i18n.E("api.error.field_required", "field", f.Localized(current).Label)
		}
	}
	return nil
}

// ---------------------------- DNS 账户 ----------------------------

func (s *Server) listDNSAccounts(c *gin.Context) {
	list, err := s.Store.ListDNSAccounts()
	if err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	for i := range list {
		maskDNSAccount(&list[i])
	}
	ok(c, list)
}

// maskDNSAccount 隐藏凭据中的密钥字段，避免接口把明文密钥回传到前端。
func maskDNSAccount(item *model.DNSAccount) {
	if item == nil {
		return
	}
	def, found := service.DNSProviderInfo(item.Provider)
	if !found {
		item.Config = map[string]string{}
		return
	}
	item.Config = service.MaskProviderConfig(def, item.Config)
}

type dnsAccountBody struct {
	Name     string            `json:"name"`
	Provider string            `json:"provider"`
	Config   map[string]string `json:"config"`
	Remark   string            `json:"remark"`
}

func (b *dnsAccountBody) validate(current i18n.Locale, base map[string]string) error {
	b.Name = strings.TrimSpace(b.Name)
	b.Provider = strings.TrimSpace(b.Provider)
	if b.Name == "" {
		return i18n.E("api.error.dns_name_required")
	}
	def, found := service.DNSProviderInfo(b.Provider)
	if !found {
		return i18n.E("api.error.dns_provider_unsupported")
	}
	if b.Config == nil {
		b.Config = map[string]string{}
	}
	merged := service.MergeProviderConfig(def, base, b.Config)
	if err := validateFields(def.Fields, merged, current); err != nil {
		return err
	}
	b.Config = service.FilterAuthConfig(def, merged)
	return nil
}

func (s *Server) createDNSAccount(c *gin.Context) {
	var body dnsAccountBody
	if err := c.ShouldBindJSON(&body); err != nil {
		failKey(c, http.StatusBadRequest, "api.error.invalid_params")
		return
	}
	if err := body.validate(locale(c), nil); err != nil {
		failErr(c, http.StatusBadRequest, err)
		return
	}
	item := &model.DNSAccount{Name: body.Name, Provider: body.Provider, Config: body.Config, Remark: body.Remark}
	if err := s.Store.CreateDNSAccount(item); err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	s.addLog(c, "dns", item.ID, "info", "log.dns.created", map[string]any{"name": item.Name})
	maskDNSAccount(item)
	ok(c, item)
}

func (s *Server) updateDNSAccount(c *gin.Context) {
	id, okID := parseID(c)
	if !okID {
		return
	}
	var body dnsAccountBody
	if err := c.ShouldBindJSON(&body); err != nil {
		failKey(c, http.StatusBadRequest, "api.error.invalid_params")
		return
	}
	item, err := s.Store.GetDNSAccount(id)
	if err != nil {
		failKey(c, http.StatusNotFound, "api.error.dns_account_not_found")
		return
	}
	// 只有服务商未变化时才复用已有密钥，避免把旧服务商的密钥带到新服务商。
	// 即使服务商不变，只要连接/目标字段发生变化，也必须重新提交密钥，
	// 否则写权限可把旧密钥发往攻击者修改后的目标。
	incoming := maps.Clone(body.Config)
	var base map[string]string
	if item.Provider == strings.TrimSpace(body.Provider) {
		base = item.Config
		if def, found := service.DNSProviderInfo(item.Provider); found {
			if err := service.RequireSecretsOnChange(def, item.Config, incoming); err != nil {
				failErr(c, http.StatusBadRequest, err)
				return
			}
		}
	}
	if err := body.validate(locale(c), base); err != nil {
		failErr(c, http.StatusBadRequest, err)
		return
	}
	resetDNSVerifyIfChanged(item, body.Provider, body.Config)
	item.Name = body.Name
	item.Provider = body.Provider
	item.Config = body.Config
	item.Remark = body.Remark
	if err := s.Store.UpdateDNSAccount(item); err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	s.addLog(c, "dns", item.ID, "info", "log.dns.updated", map[string]any{"name": item.Name})
	maskDNSAccount(item)
	ok(c, item)
}

func (s *Server) deleteDNSAccount(c *gin.Context) {
	id, okID := parseID(c)
	if !okID {
		return
	}
	tasks, _ := s.Store.ListTasks()
	for _, t := range tasks {
		if taskUsesDNSAccount(&t, id) {
			failKey(c, http.StatusBadRequest, "api.error.dns_in_use", "name", t.Name)
			return
		}
	}
	item, _ := s.Store.GetDNSAccount(id)
	if err := s.Store.DeleteDNSAccount(id); err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	name := ""
	if item != nil {
		name = item.Name
	}
	s.addLog(c, "dns", id, "warning", "log.dns.deleted", map[string]any{"name": name})
	ok(c, gin.H{"message": i18n.T(locale(c), "api.ok.deleted", nil)})
}

// ---------------------------- 目标凭据 ----------------------------

func (s *Server) listDeployAccounts(c *gin.Context) {
	list, err := s.Store.ListDeployAccounts()
	if err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	// 无凭据目标（local）不再作为目标凭据展示；历史行仍保留在数据库中，
	// 不影响任务节点的直连配置与历史数据兼容。
	out := make([]model.DeployAccount, 0, len(list))
	for i := range list {
		if def, found := service.DeployTypeInfo(list[i].Type); found && def.Credentialless {
			continue
		}
		maskDeployAccount(&list[i])
		out = append(out, list[i])
	}
	ok(c, out)
}

// maskDeployAccount 隐藏目标凭据中的密码、私钥和访问令牌。
func maskDeployAccount(item *model.DeployAccount) {
	if item == nil {
		return
	}
	def, found := service.DeployTypeInfo(item.Type)
	if !found {
		// 完全未知的插件类型无法判断哪些字段是密钥。保留字段名但清空全部值，
		// 避免明文密钥经接口返回；同时不要删除配置，防止编辑保存后丢失数据。
		for key := range item.Config {
			item.Config[key] = ""
		}
		return
	}
	item.Config = service.MaskProviderConfig(def, item.Config)
}

type deployAccountBody struct {
	Name   string            `json:"name"`
	Type   string            `json:"type"`
	Config map[string]string `json:"config"`
	Remark string            `json:"remark"`
}

func (b *deployAccountBody) validate(current i18n.Locale, base map[string]string) error {
	b.Name = strings.TrimSpace(b.Name)
	b.Type = strings.TrimSpace(b.Type)
	if b.Name == "" {
		return i18n.E("api.error.deploy_name_required")
	}
	def, found := service.DeployTypeInfo(b.Type)
	if !found {
		return i18n.E("api.error.deploy_type_unsupported")
	}
	if def.Credentialless {
		// local 等无凭据目标直接在任务部署节点中配置，不创建目标凭据。
		return i18n.E("api.error.deploy_type_no_credential")
	}
	if b.Config == nil {
		b.Config = map[string]string{}
	}
	merged := service.MergeProviderConfig(def, base, b.Config)
	if err := validateFields(def.Fields, merged, current); err != nil {
		return err
	}
	// 凭据只保存认证与连接信息；部署路径、站点、域名等参数由任务流程的部署节点保存。
	b.Config = service.FilterAuthConfig(def, merged)
	return nil
}

func (s *Server) createDeployAccount(c *gin.Context) {
	var body deployAccountBody
	if err := c.ShouldBindJSON(&body); err != nil {
		failKey(c, http.StatusBadRequest, "api.error.invalid_params")
		return
	}
	if err := body.validate(locale(c), nil); err != nil {
		failErr(c, http.StatusBadRequest, err)
		return
	}
	item := &model.DeployAccount{Name: body.Name, Type: body.Type, Config: body.Config, Remark: body.Remark}
	if err := s.Store.CreateDeployAccount(item); err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	s.addLog(c, "deploy", item.ID, "info", "log.deploy.created", map[string]any{"name": item.Name})
	maskDeployAccount(item)
	ok(c, item)
}

func (s *Server) updateDeployAccount(c *gin.Context) {
	id, okID := parseID(c)
	if !okID {
		return
	}
	var body deployAccountBody
	if err := c.ShouldBindJSON(&body); err != nil {
		failKey(c, http.StatusBadRequest, "api.error.invalid_params")
		return
	}
	item, err := s.Store.GetDeployAccount(id)
	if err != nil {
		failKey(c, http.StatusNotFound, "api.error.deploy_account_not_found")
		return
	}
	// 只有凭据类型未变化时才复用已有密钥，避免类型切换后残留旧凭据。
	// 连接目标（host/port/endpoint 等）变化时强制重新输入密钥，防止
	// “修改目标 + 留空密钥”把已保存的 SSH 密码/面板令牌发往攻击者主机。
	incoming := maps.Clone(body.Config)
	var base map[string]string
	if item.Type == strings.TrimSpace(body.Type) {
		base = item.Config
		if def, found := service.DeployTypeInfo(item.Type); found {
			if err := service.RequireSecretsOnChange(def, item.Config, incoming); err != nil {
				failErr(c, http.StatusBadRequest, err)
				return
			}
		}
	}
	if err := body.validate(locale(c), base); err != nil {
		failErr(c, http.StatusBadRequest, err)
		return
	}
	resetDeployVerifyIfChanged(item, body.Type, body.Config)
	item.Name = body.Name
	item.Type = body.Type
	item.Config = body.Config
	item.Remark = body.Remark
	if err := s.Store.UpdateDeployAccount(item); err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	s.addLog(c, "deploy", item.ID, "info", "log.deploy.updated", map[string]any{"name": item.Name})
	maskDeployAccount(item)
	ok(c, item)
}

func (s *Server) deleteDeployAccount(c *gin.Context) {
	id, okID := parseID(c)
	if !okID {
		return
	}
	tasks, _ := s.Store.ListTasks()
	for _, t := range tasks {
		for _, node := range t.EffectivePipeline() {
			if node.Type == model.PipelineDeploy && node.Config.DeployAccountID == id {
				failKey(c, http.StatusBadRequest, "api.error.deploy_in_use", "name", t.Name)
				return
			}
		}
	}
	item, _ := s.Store.GetDeployAccount(id)
	if err := s.Store.DeleteDeployAccount(id); err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	name := ""
	if item != nil {
		name = item.Name
	}
	s.addLog(c, "deploy", id, "warning", "log.deploy.deleted", map[string]any{"name": name})
	ok(c, gin.H{"message": i18n.T(locale(c), "api.ok.deleted", nil)})
}
