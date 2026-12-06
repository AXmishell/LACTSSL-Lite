package service

import (
	"context"
	"strings"
	"time"

	"lactssl/internal/i18n"
	"lactssl/internal/model"
	pluginapi "lactssl/internal/plugin"
)

// builtinDeployFunc 是内置部署目标的统一签名。
// manager 仅 SSH 的 TOFU 指纹回写需要，纯函数型目标可忽略。
type builtinDeployFunc func(ctx context.Context, manager *Manager, cert *model.Certificate, cfg map[string]string, account *model.DeployAccount) error

// builtinDeployers 把主程序内置的部署类型映射到具体实现。
// 只有本地文件与 SSH 属于内置目标；FTP、Webhook、CDN、面板等目标
// 由 Lua/外部部署插件提供。
var builtinDeployers = map[string]builtinDeployFunc{
	"local": func(ctx context.Context, manager *Manager, cert *model.Certificate, cfg map[string]string, _ *model.DeployAccount) error {
		return deployLocal(ctx, manager, cert, cfg)
	},
	"ssh": func(ctx context.Context, manager *Manager, cert *model.Certificate, cfg map[string]string, account *model.DeployAccount) error {
		return deploySSH(ctx, manager, cert, cfg, account)
	},
}

// BuiltinDeployTypeIDs 返回内置部署类型集合，供外部插件扫描时避让。
func BuiltinDeployTypeIDs() map[string]bool {
	out := make(map[string]bool, len(builtinDeployers))
	for id := range builtinDeployers {
		out[id] = true
	}
	return out
}

// builtinDeployTypeInfo 只查找内置定义，不包含外部插件。
func builtinDeployTypeInfo(value string) (ProviderDef, bool) {
	value = strings.TrimSpace(value)
	for _, provider := range DeployTypes {
		if provider.Value == value {
			return provider, true
		}
	}
	return ProviderDef{}, false
}

// builtinDeployer 是内置部署目标对 pluginapi.Deployer 的适配。
type builtinDeployer struct {
	id      string
	manager *Manager
	fn      builtinDeployFunc
}

func (d builtinDeployer) ID() string               { return d.id }
func (d builtinDeployer) Aliases() []string        { return nil }
func (d builtinDeployer) Source() pluginapi.Source { return pluginapi.SourceBuiltin }

func (d builtinDeployer) Deploy(ctx context.Context, req pluginapi.DeployRequest) error {
	def, found := builtinDeployTypeInfo(d.id)
	if !found {
		return i18n.E("service.deploy.type_unsupported", "type", d.id)
	}
	cfg := MergeDeployConfig(def, req.Auth, req.Config)
	account := &model.DeployAccount{ID: req.AccountID, Type: d.id, Config: req.Auth}
	return d.fn(ctx, d.manager, certificateFromRequest(req.Certificate), cfg, account)
}

// deployerFor 返回内置或外部部署器；内置实现优先，避免插件覆盖。
func (m *Manager) deployerFor(id string) (pluginapi.Deployer, bool) {
	id = strings.ToLower(strings.TrimSpace(id))
	if fn, ok := builtinDeployers[id]; ok {
		return builtinDeployer{id: id, manager: m, fn: fn}, true
	}
	return pluginapi.LookupDeployer(id)
}

// DeployBuiltin 调用主程序内置的部署实现（本地文件与 SSH）。
// 插件目标由 lactssl/internal/plugin（实现在 internal/plugin/internal/host/deploy）
// 的注册表负责，不经过该函数。
func DeployBuiltin(ctx context.Context, id string, cert *model.Certificate, auth, deployCfg map[string]string) error {
	id = strings.ToLower(strings.TrimSpace(id))
	fn, ok := builtinDeployers[id]
	if !ok {
		return i18n.E("service.deploy.type_unsupported", "type", id)
	}
	def, found := builtinDeployTypeInfo(id)
	if !found {
		return i18n.E("service.deploy.type_unsupported", "type", id)
	}
	cfg := MergeDeployConfig(def, auth, deployCfg)
	return fn(ctx, nil, cert, cfg, &model.DeployAccount{Type: id, Config: auth})
}

// pluginCertificate 构造交给插件的证书材料。
func pluginCertificate(cert *model.Certificate) pluginapi.DeployCertificate {
	if cert == nil {
		return pluginapi.DeployCertificate{}
	}
	out := pluginapi.DeployCertificate{
		Domain:       cert.PrimaryDomain,
		Domains:      append([]string(nil), cert.Domains...),
		Issuer:       cert.Issuer,
		Serial:       cert.Serial,
		CertPEM:      cert.CertPEM,
		FullchainPEM: cert.FullchainPEM,
		KeyPEM:       cert.KeyPEM,
	}
	if !cert.NotBefore.IsZero() {
		out.NotBefore = cert.NotBefore.Format(time.RFC3339)
	}
	if !cert.NotAfter.IsZero() {
		out.NotAfter = cert.NotAfter.Format(time.RFC3339)
	}
	if cert.SM2Bundle != nil {
		out.SM2 = &pluginapi.SM2Certificate{
			SignCertPEM:      cert.SM2Bundle.SM2SignCertPEM,
			SignKeyPEM:       cert.SM2Bundle.SM2SignKeyPEM,
			SignFullchainPEM: cert.SM2Bundle.SM2SignFullchainPEM,
			EncCertPEM:       cert.SM2Bundle.SM2EncCertPEM,
			EncKeyPEM:        cert.SM2Bundle.SM2EncKeyPEM,
			EncFullchainPEM:  cert.SM2Bundle.SM2EncFullchainPEM,
		}
	}
	return out
}

// certificateFromRequest 把插件请求还原为内部证书结构，供内置实现复用。
func certificateFromRequest(value pluginapi.DeployCertificate) *model.Certificate {
	out := &model.Certificate{
		Domains:       append([]string(nil), value.Domains...),
		PrimaryDomain: value.Domain,
		Issuer:        value.Issuer,
		Serial:        value.Serial,
		CertPEM:       value.CertPEM,
		FullchainPEM:  value.FullchainPEM,
		KeyPEM:        value.KeyPEM,
	}
	if out.PrimaryDomain == "" && len(out.Domains) > 0 {
		out.PrimaryDomain = out.Domains[0]
	}
	if value.NotBefore != "" {
		if parsed, err := time.Parse(time.RFC3339, value.NotBefore); err == nil {
			out.NotBefore = parsed
		}
	}
	if value.NotAfter != "" {
		if parsed, err := time.Parse(time.RFC3339, value.NotAfter); err == nil {
			out.NotAfter = parsed
		}
	}
	if value.SM2 != nil {
		out.HasSM2 = true
		out.SM2Bundle = &model.CertificateBundle{
			SM2SignCertPEM:      value.SM2.SignCertPEM,
			SM2SignKeyPEM:       value.SM2.SignKeyPEM,
			SM2SignFullchainPEM: value.SM2.SignFullchainPEM,
			SM2EncCertPEM:       value.SM2.EncCertPEM,
			SM2EncKeyPEM:        value.SM2.EncKeyPEM,
			SM2EncFullchainPEM:  value.SM2.EncFullchainPEM,
		}
	}
	return out
}
