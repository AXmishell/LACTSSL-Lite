package api

import (
	"database/sql"
	"errors"
	"net/http"
	"sort"

	"github.com/gin-gonic/gin"

	"lactssl/internal/caref"
	"lactssl/internal/i18n"
	"lactssl/internal/model"
	"lactssl/internal/service"
)

// caRateLimitKey 是实际限速表的唯一维度，用于官方参考导入去重。
type caRateLimitKey struct {
	CAValue       string
	Scope         string
	Metric        string
	Endpoint      string
	WindowSeconds int
}

func carRateLimitKeyOf(item model.CARateLimit) caRateLimitKey {
	return caRateLimitKey{
		CAValue:       item.CAValue,
		Scope:         item.Scope,
		Metric:        item.Metric,
		Endpoint:      item.Endpoint,
		WindowSeconds: item.WindowSeconds,
	}
}

// listCARateLimitSuggestions 返回智能维护状态、待处理观测建议和官方参考缺口。
func (s *Server) listCARateLimitSuggestions(c *gin.Context) {
	enabled, _ := s.Store.GetSetting(service.RateLimitIntelligentSettingKey)
	observations, err := s.Store.ListPendingCARateLimitObservations()
	if err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	missing, err := s.countMissingOfficialCARateLimits()
	if err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	ok(c, gin.H{
		"enabled":          enabled == "1",
		"observations":     observations,
		"official_missing": missing,
	})
}

// setCARateLimitIntelligent 开启或关闭 429 观测学习。
func (s *Server) setCARateLimitIntelligent(c *gin.Context) {
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		failKey(c, http.StatusBadRequest, "api.error.invalid_params")
		return
	}
	value := "0"
	if body.Enabled {
		value = "1"
	}
	if err := s.Store.SetSetting(service.RateLimitIntelligentSettingKey, value); err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	ok(c, gin.H{"enabled": body.Enabled})
}

// importOfficialCARateLimits 把官方参考快照中缺失的条目导入实际限速表。
// 已存在的同维度记录不会被覆盖，避免冲掉管理员维护的实测值。
func (s *Server) importOfficialCARateLimits(c *gin.Context) {
	existing, err := s.Store.ListCARateLimits()
	if err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	seen := make(map[caRateLimitKey]bool, len(existing))
	for _, item := range existing {
		seen[carRateLimitKeyOf(item)] = true
	}

	profiles := caref.All()
	values := make([]string, 0, len(profiles))
	for value := range profiles {
		values = append(values, value)
	}
	sort.Strings(values)

	created, skipped := 0, 0
	for _, caValue := range values {
		for _, item := range profiles[caValue].Items {
			key := caRateLimitKey{
				CAValue:       caValue,
				Scope:         item.Scope,
				Metric:        item.Metric,
				Endpoint:      item.Endpoint,
				WindowSeconds: item.WindowSeconds,
			}
			if seen[key] {
				skipped++
				continue
			}
			row := &model.CARateLimit{
				CAValue:       caValue,
				Scope:         item.Scope,
				Metric:        item.Metric,
				Endpoint:      item.Endpoint,
				Limit:         item.Limit,
				WindowSeconds: item.WindowSeconds,
				Burst:         item.Burst,
				Source:        model.CARateLimitSourceOfficial,
			}
			if err := s.Store.CreateCARateLimit(row); err != nil {
				failErr(c, http.StatusInternalServerError, err)
				return
			}
			seen[key] = true
			created++
		}
	}
	if created > 0 {
		s.Store.AddLogKey("ca", 0, "info", "log.ca.rate_limit_official_imported", map[string]any{
			"created": created,
			"skipped": skipped,
		})
	}
	ok(c, gin.H{"created": created, "skipped": skipped})
}

// acceptCARateLimitObservation 采纳一条观测建议，写入实际限速表。
func (s *Server) acceptCARateLimitObservation(c *gin.Context) {
	id, okID := parseID(c)
	if !okID {
		return
	}
	observation, err := s.Store.GetCARateLimitObservation(id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			failKey(c, http.StatusNotFound, "api.error.ca_rate_limit_observation_not_found")
			return
		}
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	if observation.Status != "pending" {
		failKey(c, http.StatusConflict, "api.error.ca_rate_limit_observation_done")
		return
	}

	item, err := s.Store.GetCARateLimitByKey(observation.CAValue, observation.Scope, observation.Metric,
		observation.Endpoint, observation.WindowSeconds)
	if errors.Is(err, sql.ErrNoRows) {
		item = &model.CARateLimit{
			CAValue:       observation.CAValue,
			Scope:         observation.Scope,
			Metric:        observation.Metric,
			Endpoint:      observation.Endpoint,
			Limit:         observation.Limit,
			WindowSeconds: observation.WindowSeconds,
			Burst:         observation.Burst,
			Source:        model.CARateLimitSourceObserved,
		}
		if err := s.Store.CreateCARateLimit(item); err != nil {
			failErr(c, http.StatusInternalServerError, err)
			return
		}
	} else if err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	} else {
		item.Limit = observation.Limit
		item.Burst = observation.Burst
		item.Source = model.CARateLimitSourceObserved
		if err := s.Store.UpdateCARateLimit(item); err != nil {
			failErr(c, http.StatusInternalServerError, err)
			return
		}
	}
	if err := s.Store.SetCARateLimitObservationStatus(observation.ID, "accepted"); err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	s.Store.AddLogKey("ca", item.ID, "info", "log.ca.rate_limit_observation_accepted", map[string]any{
		"ca": item.CAValue, "metric": item.Metric,
	})
	updated, err := s.Store.GetCARateLimit(item.ID)
	if err != nil {
		ok(c, item)
		return
	}
	ok(c, updated)
}

// dismissCARateLimitObservation 忽略一条观测建议。
func (s *Server) dismissCARateLimitObservation(c *gin.Context) {
	id, okID := parseID(c)
	if !okID {
		return
	}
	observation, err := s.Store.GetCARateLimitObservation(id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			failKey(c, http.StatusNotFound, "api.error.ca_rate_limit_observation_not_found")
			return
		}
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	if observation.Status != "pending" {
		failKey(c, http.StatusConflict, "api.error.ca_rate_limit_observation_done")
		return
	}
	if err := s.Store.SetCARateLimitObservationStatus(id, "dismissed"); err != nil {
		failErr(c, http.StatusInternalServerError, err)
		return
	}
	ok(c, gin.H{"message": i18n.T(locale(c), "api.ok.saved", nil)})
}

// countMissingOfficialCARateLimits 统计官方参考中有、实际表中还没有的条目数。
func (s *Server) countMissingOfficialCARateLimits() (int, error) {
	existing, err := s.Store.ListCARateLimits()
	if err != nil {
		return 0, err
	}
	seen := make(map[caRateLimitKey]bool, len(existing))
	for _, item := range existing {
		seen[carRateLimitKeyOf(item)] = true
	}
	missing := 0
	for caValue, profile := range caref.All() {
		for _, item := range profile.Items {
			key := caRateLimitKey{
				CAValue:       caValue,
				Scope:         item.Scope,
				Metric:        item.Metric,
				Endpoint:      item.Endpoint,
				WindowSeconds: item.WindowSeconds,
			}
			if !seen[key] {
				missing++
			}
		}
	}
	return missing, nil
}
