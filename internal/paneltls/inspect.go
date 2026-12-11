package paneltls

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"lactssl/internal/store"
	"lactssl/internal/util"
)

// newSealer 创建面板 TLS 配置的加密组件。
func newSealer(secret []byte) (*util.Cipher, error) {
	sealer, err := util.NewCipher(append([]byte("lactssl-panel-tls\x00"), secret...))
	if err != nil {
		return nil, fmt.Errorf("初始化面板 TLS 加密组件失败: %w", err)
	}
	return sealer, nil
}

// Inspect 读取已保存的面板 TLS 配置，不要求证书当前有效。
// 供 CLI 查看状态或在证书异常时执行关闭操作。
func Inspect(st *store.Store, secret []byte) (Status, error) {
	if st == nil {
		return Status{}, fmt.Errorf("store is required")
	}
	sealer, err := newSealer(secret)
	if err != nil {
		return Status{}, err
	}
	raw, err := st.GetSetting(settingKey)
	if err != nil {
		return Status{}, fmt.Errorf("读取面板 TLS 配置失败: %w", err)
	}
	if strings.TrimSpace(raw) == "" {
		return Status{}, nil
	}
	plain, err := sealer.Decrypt(raw)
	if err != nil {
		return Status{}, fmt.Errorf("解密面板 TLS 配置失败: %w", err)
	}
	var cfg Config
	if err := json.Unmarshal([]byte(plain), &cfg); err != nil {
		return Status{}, fmt.Errorf("解析面板 TLS 配置失败: %w", err)
	}
	acmeConfig := cfg.ACME
	if acmeConfig.Domains == nil {
		acmeConfig.Domains = []string{}
	}
	status := Status{Enabled: cfg.Enabled, Source: cfg.Source, ACME: acmeConfig}
	if !cfg.UpdatedAt.IsZero() {
		updated := cfg.UpdatedAt
		status.UpdatedAt = &updated
	}
	if cfg.CertPEM != "" && cfg.KeyPEM != "" {
		if loaded, err := parseCertificate([]byte(cfg.CertPEM), []byte(cfg.KeyPEM)); err == nil && loaded.leaf != nil {
			info := certificateInfo(loaded.leaf)
			status.Certificate = &info
		}
	}
	return status, nil
}

// Disable 关闭面板 HTTPS 并保留可解析的证书，供下次重新启用。
// 与 Manager.SetEnabled 不同，本函数不要求当前证书有效，避免证书过期后
// 无法通过 CLI 关闭 HTTPS。
func Disable(st *store.Store, secret []byte) error {
	if st == nil {
		return fmt.Errorf("store is required")
	}
	sealer, err := newSealer(secret)
	if err != nil {
		return err
	}
	raw, err := st.GetSetting(settingKey)
	if err != nil {
		return fmt.Errorf("读取面板 TLS 配置失败: %w", err)
	}
	var cfg Config
	if strings.TrimSpace(raw) != "" {
		if plain, decryptErr := sealer.Decrypt(raw); decryptErr == nil {
			_ = json.Unmarshal([]byte(plain), &cfg)
		}
	}
	cfg.Enabled = false
	cfg.UpdatedAt = time.Now().UTC()
	data, err := json.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("编码面板 TLS 配置失败: %w", err)
	}
	sealed, err := sealer.Encrypt(string(data))
	if err != nil {
		return fmt.Errorf("加密面板 TLS 配置失败: %w", err)
	}
	if err := st.SetSetting(settingKey, sealed); err != nil {
		return fmt.Errorf("保存面板 TLS 配置失败: %w", err)
	}
	return nil
}
