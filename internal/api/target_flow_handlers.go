package api

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"lactssl/internal/i18n"
	"lactssl/internal/model"
)

type targetFlowPreviewBody struct {
	Sources     []model.TargetSource      `json:"sources"`
	SiteDomains map[string][]string       `json:"site_domains"`
	Selection   model.SiteSelection       `json:"selection"`
	Policy      model.CertPolicy          `json:"policy"`
	Overrides   []model.CertGroupOverride `json:"group_overrides"`
	FlowMode    string                    `json:"flow_mode"`
	Challenge   string                    `json:"challenge"`
	PublicCA    *bool                     `json:"public_ca"`
	// NoKeyStorage 与申请节点保持一致，预览时不再推荐复用已有证书。
	NoKeyStorage bool `json:"no_key_storage"`
}

// targetFlowPlanBody 在预览请求基础上增加调用方提供的站点快照。
type targetFlowPlanBody struct {
	Sources      []model.TargetSource      `json:"sources"`
	Sites        []model.TargetSite        `json:"sites"`
	SiteDomains  map[string][]string       `json:"site_domains"`
	Selection    model.SiteSelection       `json:"selection"`
	Policy       model.CertPolicy          `json:"policy"`
	Overrides    []model.CertGroupOverride `json:"group_overrides"`
	FlowMode     string                    `json:"flow_mode"`
	Challenge    string                    `json:"challenge"`
	PublicCA     *bool                     `json:"public_ca"`
	NoKeyStorage bool                      `json:"no_key_storage"`
}

// targetFlowTaskInput 复用预览与纯分组接口的流程模式/校验方式规范化。
func targetFlowTaskInput(flowMode, challenge string, cfg model.TargetFlowConfig) (*taskBody, error) {
	flowMode = strings.ToLower(strings.TrimSpace(flowMode))
	if flowMode == "" {
		flowMode = model.FlowTargetBeta
	}
	if flowMode != model.FlowTargetBeta && flowMode != model.FlowTargetHTTP01 {
		return nil, i18n.E("task.error.flow_mode_unsupported", "mode", flowMode)
	}
	challenge = strings.ToLower(strings.TrimSpace(challenge))
	if flowMode == model.FlowTargetHTTP01 {
		challenge = "http01"
	} else {
		challenge = "dns01"
	}
	cfg.Challenge = challenge
	return &taskBody{
		FlowMode:   flowMode,
		Challenge:  challenge,
		TargetFlow: cfg,
	}, nil
}

// previewTargetFlow 读取目标站点并返回智能选取与证书分组预览。
// 预览只读，不会写入证书或修改目标系统。
func (s *Server) previewTargetFlow(c *gin.Context) {
	var body targetFlowPreviewBody
	if err := c.ShouldBindJSON(&body); err != nil {
		failKey(c, http.StatusBadRequest, "api.error.invalid_params")
		return
	}
	taskInput, err := targetFlowTaskInput(body.FlowMode, body.Challenge, model.TargetFlowConfig{
		Sources:     body.Sources,
		SiteDomains: body.SiteDomains,
		Selection:   body.Selection,
		Policy:      body.Policy,
		Overrides:   body.Overrides,
	})
	if err != nil {
		failErr(c, http.StatusBadRequest, err)
		return
	}
	publicCA := true
	if body.PublicCA != nil {
		publicCA = *body.PublicCA
	}
	taskInput.PublicCA = body.PublicCA
	if err := s.normalizeTargetFlow(taskInput); err != nil {
		failErr(c, http.StatusBadRequest, err)
		return
	}
	preview, err := s.Manager.PreviewTargetFlow(c.Request.Context(), taskInput.TargetFlow, locale(c), publicCA, body.NoKeyStorage)
	if err != nil {
		failErr(c, http.StatusBadRequest, err)
		return
	}
	ok(c, preview)
}

// planTargetFlow 使用请求中的站点快照做纯分组预览，不访问部署目标。
func (s *Server) planTargetFlow(c *gin.Context) {
	var body targetFlowPlanBody
	if err := c.ShouldBindJSON(&body); err != nil {
		failKey(c, http.StatusBadRequest, "api.error.invalid_params")
		return
	}
	taskInput, err := targetFlowTaskInput(body.FlowMode, body.Challenge, model.TargetFlowConfig{
		Sources:     body.Sources,
		SiteDomains: body.SiteDomains,
		Selection:   body.Selection,
		Policy:      body.Policy,
		Overrides:   body.Overrides,
	})
	if err != nil {
		failErr(c, http.StatusBadRequest, err)
		return
	}
	publicCA := true
	if body.PublicCA != nil {
		publicCA = *body.PublicCA
	}
	taskInput.PublicCA = body.PublicCA
	if err := s.normalizeTargetFlow(taskInput); err != nil {
		failErr(c, http.StatusBadRequest, err)
		return
	}
	preview, err := s.Manager.PlanTargetSites(body.Sites, taskInput.TargetFlow, publicCA, body.NoKeyStorage, locale(c))
	if err != nil {
		failErr(c, http.StatusBadRequest, err)
		return
	}
	ok(c, preview)
}
