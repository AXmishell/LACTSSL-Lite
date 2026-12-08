package service

import (
	"testing"

	"lactssl/internal/i18n"
	"lactssl/internal/model"
)

func TestBuildCertGroupsSingleLabelExtraDomain(t *testing.T) {
	sites := []model.TargetSite{{
		Key:      "site-1",
		Domains:  []string{"localhost"},
		Selected: true,
		Status:   model.SiteStatusReady,
	}}
	policy := model.CertPolicy{
		Strategy:          model.StrategySingle,
		MaxDomainsPerCert: 100,
		ExtraDomains:      map[string][]string{"all": {"localhost"}},
	}

	groups, _, err := BuildCertGroups(sites, policy, nil, false, i18n.Default)
	if err != nil {
		t.Fatalf("private CA target flow should accept localhost, got %v", err)
	}
	if len(groups) != 1 || len(groups[0].Domains) != 1 || groups[0].Domains[0] != "localhost" {
		t.Fatalf("groups = %#v, want single localhost group", groups)
	}

	if _, _, err := BuildCertGroups(sites, policy, nil, true, i18n.Default); err == nil {
		t.Fatal("public CA target flow should reject localhost")
	}

	// 站点域名本身合法时，额外域名仍要按 CA 类型校验。
	sites = []model.TargetSite{{
		Key:      "site-1",
		Domains:  []string{"example.com"},
		Selected: true,
		Status:   model.SiteStatusReady,
	}}
	groups, _, err = BuildCertGroups(sites, policy, nil, false, i18n.Default)
	if err != nil {
		t.Fatalf("private CA should accept localhost extra domain, got %v", err)
	}
	if len(groups) != 1 || len(groups[0].Domains) != 2 || groups[0].Domains[1] != "localhost" {
		t.Fatalf("groups = %#v, want example.com with localhost extra domain", groups)
	}
	if _, _, err := BuildCertGroups(sites, policy, nil, true, i18n.Default); err == nil {
		t.Fatal("public CA should reject localhost extra domain")
	}
}
