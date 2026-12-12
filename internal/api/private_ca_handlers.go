package api

import (
	"fmt"
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/gin-gonic/gin"

	"lactssl/internal/i18n"
	"lactssl/internal/ratelimit"
	"lactssl/internal/service"
)

func (s *Server) listPrivateCAs(c *gin.Context) {
	list, err := s.Store.ListPrivateCAs()
	if err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	ok(c, list)
}

func (s *Server) createPrivateCA(c *gin.Context) {
	// RSA 4096 生成开销较大，限制同一客户端的高频创建。
	if allowed, wait := s.allow(ratelimit.PrivateCACreate, "privateca:create:"+s.clientRateKey(c)); !allowed {
		rateLimited(c, wait)
		return
	}
	var body struct {
		Name               string `json:"name"`
		CommonName         string `json:"common_name"`
		Organization       string `json:"organization"`
		OrganizationalUnit string `json:"organizational_unit"`
		Country            string `json:"country"`
		State              string `json:"state"`
		Locality           string `json:"locality"`
		Email              string `json:"email"`
		SerialNumber       string `json:"serial_number"`
		KeyType            string `json:"key_type"`
		ValidDays          int    `json:"valid_days"`
		ParentID           int64  `json:"parent_id"`
		// NotForIssuing 为根 CA 的默认选项：仅作为信任锚，不直接签发 SSL 证书。
		NotForIssuing *bool `json:"not_for_issuing"`
		Advanced      struct {
			PathLen      *int     `json:"path_len"`
			KeyUsage     []string `json:"key_usage"`
			ExtKeyUsage  []string `json:"ext_key_usage"`
			DNSNames     []string `json:"dns_names"`
			IPAddresses  []string `json:"ip_addresses"`
			PermittedDNS []string `json:"permitted_dns"`
			ExcludedDNS  []string `json:"excluded_dns"`
			PermittedIPs []string `json:"permitted_ips"`
			ExcludedIPs  []string `json:"excluded_ips"`
			CRLURLs      []string `json:"crl_urls"`
			OCSPURLs     []string `json:"ocsp_urls"`
			IssuerURL    string   `json:"issuer_url"`
			PolicyOIDs   []string `json:"policy_oids"`
			CPSURL       string   `json:"cps_url"`
		} `json:"advanced"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		failKey(c, http.StatusBadRequest, "api.error.invalid_params")
		return
	}

	// 根 CA 默认“不可用于签发证书”，只作为信任锚；中间 CA 会由服务层忽略该标记。
	notForIssuing := true
	if body.NotForIssuing != nil {
		notForIssuing = *body.NotForIssuing
	}

	request := service.PrivateCARequest{
		Name:               body.Name,
		CommonName:         body.CommonName,
		Organization:       body.Organization,
		OrganizationalUnit: body.OrganizationalUnit,
		Country:            body.Country,
		State:              body.State,
		Locality:           body.Locality,
		Email:              body.Email,
		SerialNumber:       body.SerialNumber,
		KeyType:            body.KeyType,
		ValidDays:          body.ValidDays,
		ParentID:           body.ParentID,
		NotForIssuing:      notForIssuing,
		PathLen:            body.Advanced.PathLen,
		KeyUsage:           body.Advanced.KeyUsage,
		ExtKeyUsage:        body.Advanced.ExtKeyUsage,
		DNSNames:           body.Advanced.DNSNames,
		IPAddresses:        body.Advanced.IPAddresses,
		PermittedDNS:       body.Advanced.PermittedDNS,
		ExcludedDNS:        body.Advanced.ExcludedDNS,
		PermittedIPs:       body.Advanced.PermittedIPs,
		ExcludedIPs:        body.Advanced.ExcludedIPs,
		CRLURLs:            body.Advanced.CRLURLs,
		OCSPURLs:           body.Advanced.OCSPURLs,
		IssuerURL:          body.Advanced.IssuerURL,
		PolicyOIDs:         body.Advanced.PolicyOIDs,
		CPSURL:             body.Advanced.CPSURL,
	}
	parentName := ""
	if body.ParentID > 0 {
		parent, err := s.Store.GetPrivateCA(body.ParentID)
		if err != nil {
			failKey(c, http.StatusBadRequest, "api.error.private_ca_parent_not_found")
			return
		}
		request.ParentCertPEM = parent.CertPEM
		request.ParentKeyPEM = parent.KeyPEM
		parentName = parent.Name
	}

	ca, err := service.GeneratePrivateCA(request)
	if err != nil {
		failErr(c, http.StatusBadRequest, err)
		return
	}
	ca.ParentName = parentName
	if err := s.Store.CreatePrivateCA(ca); err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	if err := s.syncTrustBundle(); err != nil {
		s.logger().Warn("重建私有 CA 信任链失败", "error", err)
	}
	s.addLog(c, "ca", ca.ID, "success", "log.private_ca.generated", map[string]any{"name": ca.Name, "common_name": ca.CommonName})
	ok(c, gin.H{"message": i18n.T(locale(c), "api.ok.private_ca_generated", nil)})
}

func (s *Server) importPrivateCA(c *gin.Context) {
	var body struct {
		Name     string `json:"name"`
		CertPEM  string `json:"cert_pem"`
		KeyPEM   string `json:"key_pem"`
		ParentID int64  `json:"parent_id"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		failKey(c, http.StatusBadRequest, "api.error.invalid_params")
		return
	}
	ca, err := service.ParseImportedPrivateCA(body.Name, body.CertPEM, body.KeyPEM)
	if err != nil {
		failErr(c, http.StatusBadRequest, err)
		return
	}
	if body.ParentID > 0 {
		parent, err := s.Store.GetPrivateCA(body.ParentID)
		if err != nil {
			failKey(c, http.StatusBadRequest, "api.error.private_ca_parent_not_found")
			return
		}
		if err := service.ValidateChildCA(ca.CertPEM, parent.CertPEM); err != nil {
			failErr(c, http.StatusBadRequest, err)
			return
		}
		ca.ParentID = parent.ID
		ca.ParentName = parent.Name
		ca.CAType = "intermediate"
	}
	if err := s.Store.CreatePrivateCA(ca); err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	if err := s.syncTrustBundle(); err != nil {
		s.logger().Warn("重建私有 CA 信任链失败", "error", err)
	}
	s.addLog(c, "ca", ca.ID, "warning", "log.private_ca.imported", map[string]any{"name": ca.Name, "common_name": ca.CommonName})
	ok(c, gin.H{"message": i18n.T(locale(c), "api.ok.private_ca_imported", nil)})
}

func (s *Server) updatePrivateCA(c *gin.Context) {
	id, okID := parseID(c)
	if !okID {
		return
	}
	var body struct {
		Name          string `json:"name"`
		NotForIssuing *bool  `json:"not_for_issuing"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		failKey(c, http.StatusBadRequest, "api.error.invalid_params")
		return
	}
	name := strings.TrimSpace(body.Name)
	if name == "" {
		failErr(c, http.StatusBadRequest, i18n.E("service.private_ca.name_required"))
		return
	}
	if utf8.RuneCountInString(name) > 100 {
		failKey(c, http.StatusBadRequest, "api.error.invalid_params")
		return
	}
	ca, err := s.Store.GetPrivateCA(id)
	if err != nil {
		failKey(c, http.StatusNotFound, "api.error.private_ca_not_found")
		return
	}
	notForIssuing := ca.NotForIssuing
	if body.NotForIssuing != nil {
		notForIssuing = *body.NotForIssuing
	}
	// “不可用于签发证书”仅适用于根 CA；中间 CA 始终可用于签发。
	if ca.CAType != "root" {
		notForIssuing = false
	}
	if err := s.Store.UpdatePrivateCA(id, name, notForIssuing); err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	s.addLog(c, "ca", id, "success", "log.private_ca.updated", map[string]any{"name": name})
	ok(c, gin.H{"message": i18n.T(locale(c), "api.ok.private_ca_updated", nil)})
}

func (s *Server) downloadPrivateCA(c *gin.Context) {
	id, okID := parseID(c)
	if !okID {
		return
	}
	ca, err := s.Store.GetPrivateCA(id)
	if err != nil {
		failKey(c, http.StatusNotFound, "api.error.private_ca_not_found")
		return
	}
	kind := c.DefaultQuery("type", "cert")
	if kind == "key" {
		if !s.requireReauthElevated(c) {
			return
		}
		user := getUser(c)
		if user == nil {
			failKey(c, http.StatusUnauthorized, "api.error.unauthorized")
			return
		}
		if allowed, wait := s.allow(ratelimit.PrivateCAKeyExport, "keyexport:"+fmt.Sprintf("%d", user.ID)); !allowed {
			rateLimited(c, wait)
			return
		}
	}
	var content, suffix string
	switch kind {
	case "key":
		content, suffix = ca.KeyPEM, "key"
	case "chain":
		var builder strings.Builder
		current := ca
		visited := map[int64]bool{}
		for current != nil && !visited[current.ID] {
			visited[current.ID] = true
			builder.WriteString(strings.TrimSpace(current.CertPEM))
			builder.WriteString("\n")
			if current.ParentID <= 0 {
				break
			}
			parent, err := s.Store.GetPrivateCA(current.ParentID)
			if err != nil {
				break
			}
			current = parent
		}
		content, suffix = builder.String(), "chain.crt"
	default:
		content, suffix = ca.CertPEM, "crt"
	}
	s.addLog(c, "ca", ca.ID, "info", "log.private_ca.downloaded", map[string]any{"name": ca.Name, "type": kind})
	filename := safeDownloadName(ca.CommonName) + "-" + ca.NotAfter.Format("20060102") + "." + suffix
	c.Header("Content-Disposition", "attachment; filename=\""+filename+"\"")
	c.Header("Cache-Control", "no-store")
	c.Data(http.StatusOK, "application/x-pem-file; charset=utf-8", []byte(content))
}

func (s *Server) deletePrivateCA(c *gin.Context) {
	id, okID := parseID(c)
	if !okID {
		return
	}
	ca, err := s.Store.GetPrivateCA(id)
	if err != nil {
		failKey(c, http.StatusNotFound, "api.error.private_ca_not_found")
		return
	}
	if err := s.Store.DeletePrivateCA(id); err != nil {
		failErr(c, http.StatusBadRequest, err)
		return
	}
	if err := s.syncTrustBundle(); err != nil {
		s.logger().Warn("重建私有 CA 信任链失败", "error", err)
	}
	s.addLog(c, "ca", id, "warning", "log.private_ca.deleted", map[string]any{"name": ca.Name})
	ok(c, gin.H{"message": i18n.T(locale(c), "api.ok.deleted", nil)})
}

// safeDownloadName 只保留适合放入 Content-Disposition 的 ASCII 字符。
func safeDownloadName(value string) string {
	var builder strings.Builder
	for _, r := range strings.TrimSpace(value) {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			builder.WriteRune(r)
		case unicode.IsSpace(r), r == '.':
			builder.WriteByte('-')
		}
	}
	name := strings.Trim(builder.String(), "-")
	if name == "" {
		return "private-ca"
	}
	return name
}
