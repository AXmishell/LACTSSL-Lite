package api

import (
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/gin-gonic/gin"

	"lactssl/internal/i18n"
	"lactssl/internal/model"
	"lactssl/internal/service"
)

// caRateLimitBody 是实际限速表的新增/编辑请求体。
type caRateLimitBody struct {
	CAValue       string `json:"ca_value"`
	Scope         string `json:"scope"`
	Metric        string `json:"metric"`
	Endpoint      string `json:"endpoint"`
	Limit         int    `json:"limit"`
	WindowSeconds int    `json:"window_seconds"`
	Burst         int    `json:"burst"`
	Note          string `json:"note"`
}

const (
	caRateLimitMaxScopeRunes    = 32
	caRateLimitMaxMetricRunes   = 48
	caRateLimitMaxEndpointRunes = 128
	caRateLimitMaxNoteRunes     = 500
	caRateLimitMaxValue         = 1_000_000_000
	caRateLimitMaxWindowSeconds = 31_536_000
)

func (s *Server) listCARateLimits(c *gin.Context) {
	list, err := s.Store.ListCARateLimits()
	if err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	ok(c, list)
}

func (s *Server) createCARateLimit(c *gin.Context) {
	var body caRateLimitBody
	if err := c.ShouldBindJSON(&body); err != nil {
		failKey(c, http.StatusBadRequest, "api.error.invalid_params")
		return
	}
	item, err := s.buildCARateLimit(body)
	if err != nil {
		failErr(c, http.StatusBadRequest, err)
		return
	}
	duplicate, err := s.Store.CARateLimitExists(item.CAValue, item.Scope, item.Metric, item.Endpoint, item.WindowSeconds, 0)
	if err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	if duplicate {
		failKey(c, http.StatusConflict, "api.error.ca_rate_limit_duplicate")
		return
	}
	if err := s.Store.CreateCARateLimit(item); err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	s.Store.AddLogKey("ca", item.ID, "info", "log.ca.rate_limit_created", map[string]any{
		"ca": item.CAValue, "metric": item.Metric,
	})
	ok(c, item)
}

func (s *Server) updateCARateLimit(c *gin.Context) {
	id, okID := parseID(c)
	if !okID {
		return
	}
	existing, err := s.Store.GetCARateLimit(id)
	if err != nil {
		failKey(c, http.StatusNotFound, "api.error.ca_rate_limit_not_found")
		return
	}
	var body caRateLimitBody
	if err := c.ShouldBindJSON(&body); err != nil {
		failKey(c, http.StatusBadRequest, "api.error.invalid_params")
		return
	}
	item, err := s.buildCARateLimit(body)
	if err != nil {
		failErr(c, http.StatusBadRequest, err)
		return
	}
	duplicate, err := s.Store.CARateLimitExists(item.CAValue, item.Scope, item.Metric, item.Endpoint, item.WindowSeconds, existing.ID)
	if err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	if duplicate {
		failKey(c, http.StatusConflict, "api.error.ca_rate_limit_duplicate")
		return
	}
	item.ID = existing.ID
	item.CreatedAt = existing.CreatedAt
	if err := s.Store.UpdateCARateLimit(item); err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	s.Store.AddLogKey("ca", item.ID, "info", "log.ca.rate_limit_updated", map[string]any{
		"ca": item.CAValue, "metric": item.Metric,
	})
	updated, err := s.Store.GetCARateLimit(item.ID)
	if err != nil {
		ok(c, item)
		return
	}
	ok(c, updated)
}

func (s *Server) deleteCARateLimit(c *gin.Context) {
	id, okID := parseID(c)
	if !okID {
		return
	}
	item, err := s.Store.GetCARateLimit(id)
	if err != nil {
		failKey(c, http.StatusNotFound, "api.error.ca_rate_limit_not_found")
		return
	}
	if err := s.Store.DeleteCARateLimit(id); err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	s.Store.AddLogKey("ca", id, "warning", "log.ca.rate_limit_deleted", map[string]any{
		"ca": item.CAValue, "metric": item.Metric,
	})
	ok(c, gin.H{"message": i18n.T(locale(c), "api.ok.deleted", nil)})
}

// buildCARateLimit 校验并规范化实际限速请求。
func (s *Server) buildCARateLimit(body caRateLimitBody) (*model.CARateLimit, error) {
	caValue := strings.TrimSpace(body.CAValue)
	if caValue == "" {
		return nil, i18n.E("api.error.ca_rate_limit_ca_required")
	}
	if _, private := service.ParsePrivateCAValue(caValue); private {
		return nil, i18n.E("api.error.ca_rate_limit_ca_invalid")
	}
	if _, err := s.Manager.ResolveCA(caValue); err != nil {
		return nil, i18n.E("api.error.ca_rate_limit_ca_invalid")
	}

	scope := strings.ToLower(strings.TrimSpace(body.Scope))
	if scope == "" {
		return nil, i18n.E("api.error.ca_rate_limit_scope_required")
	}
	if utf8.RuneCountInString(scope) > caRateLimitMaxScopeRunes {
		return nil, i18n.E("api.error.ca_rate_limit_scope_too_long")
	}

	metric := strings.ToLower(strings.TrimSpace(body.Metric))
	if metric == "" {
		return nil, i18n.E("api.error.ca_rate_limit_metric_required")
	}
	if utf8.RuneCountInString(metric) > caRateLimitMaxMetricRunes {
		return nil, i18n.E("api.error.ca_rate_limit_metric_too_long")
	}

	endpoint := strings.TrimSpace(body.Endpoint)
	if utf8.RuneCountInString(endpoint) > caRateLimitMaxEndpointRunes {
		return nil, i18n.E("api.error.ca_rate_limit_endpoint_too_long")
	}

	if body.Limit <= 0 || body.Limit > caRateLimitMaxValue {
		return nil, i18n.E("api.error.ca_rate_limit_limit_invalid")
	}
	if body.WindowSeconds < 0 || body.WindowSeconds > caRateLimitMaxWindowSeconds {
		return nil, i18n.E("api.error.ca_rate_limit_window_invalid")
	}
	if body.Burst < 0 || body.Burst > caRateLimitMaxValue {
		return nil, i18n.E("api.error.ca_rate_limit_burst_invalid")
	}

	note := strings.TrimSpace(body.Note)
	if utf8.RuneCountInString(note) > caRateLimitMaxNoteRunes {
		return nil, i18n.E("api.error.ca_rate_limit_note_too_long")
	}

	return &model.CARateLimit{
		CAValue:       caValue,
		Scope:         scope,
		Metric:        metric,
		Endpoint:      endpoint,
		Limit:         body.Limit,
		WindowSeconds: body.WindowSeconds,
		Burst:         body.Burst,
		Note:          note,
		Source:        model.CARateLimitSourceManual,
	}, nil
}
