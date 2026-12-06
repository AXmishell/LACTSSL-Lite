package service

import "testing"

func selectorField() FieldDef {
	return FieldDef{Key: "target", Type: "select", Default: "site"}
}

func TestResolveDeployObjectQiniuDeclaredRule(t *testing.T) {
	def := ProviderDef{
		Value: "qiniu",
		DeployFields: []FieldDef{
			{Key: "domain_type", Type: "select", Default: "cdn"},
			{Key: "domains", Type: "text", Multiple: true},
		},
		ObjectRules: []DeployObjectRule{
			{Field: "domains", Multiple: true, Fallback: true, Kind: "domain"},
		},
	}
	info, ok := ResolveDeployObject(def, nil)
	if !ok {
		t.Fatal("qiniu object rule was not resolved")
	}
	if info.Field != "domains" || !info.Multiple || !info.Fallback || info.Singleton || info.Kind != "domain" {
		t.Fatalf("ResolveDeployObject() = %#v, want domains/domain with fallback", info)
	}
}

func TestResolveDeployObjectBaotaModes(t *testing.T) {
	def := ProviderDef{
		Value: "baota",
		DeployFields: []FieldDef{
			selectorField(),
			{Key: "sites", Type: "text", Multiple: true, ShowIf: &Condition{Key: "target", Values: []string{"site", "docker"}}},
		},
		ObjectRules: []DeployObjectRule{
			{Field: "sites", Multiple: true, Fallback: true, Kind: "site", ShowIf: &Condition{Key: "target", Value: "site"}},
			{Field: "sites", Multiple: true, Fallback: false, Kind: "site", ShowIf: &Condition{Key: "target", Value: "docker"}},
			{Singleton: true, Kind: "panel", ShowIf: &Condition{Key: "target", Value: "panel"}},
		},
	}

	info, ok := ResolveDeployObject(def, map[string]string{"target": "site"})
	if !ok || info.Field != "sites" || !info.Fallback || info.Singleton || info.Kind != "site" {
		t.Fatalf("site mode = %#v ok=%v, want sites with fallback", info, ok)
	}
	info, ok = ResolveDeployObject(def, map[string]string{"target": "docker"})
	if !ok || info.Field != "sites" || info.Fallback || info.Singleton {
		t.Fatalf("docker mode = %#v ok=%v, want sites without fallback", info, ok)
	}
	info, ok = ResolveDeployObject(def, map[string]string{"target": "panel"})
	if !ok || !info.Singleton || info.Field != "" || info.Kind != "panel" {
		t.Fatalf("panel mode = %#v ok=%v, want singleton panel", info, ok)
	}
}

func TestResolveDeployObject1PanelModes(t *testing.T) {
	def := ProviderDef{
		Value: "1panel",
		DeployFields: []FieldDef{
			selectorField(),
			{Key: "website", Type: "text", ShowIf: &Condition{Key: "target", Value: "site"}},
		},
		ObjectRules: []DeployObjectRule{
			{Field: "website", Fallback: false, Kind: "site", ShowIf: &Condition{Key: "target", Value: "site"}},
			{Singleton: true, Kind: "panel", ShowIf: &Condition{Key: "target", Value: "panel"}},
		},
	}

	info, ok := ResolveDeployObject(def, map[string]string{"target": "site"})
	if !ok || info.Field != "website" || info.Multiple || info.Fallback || info.Kind != "site" {
		t.Fatalf("site mode = %#v ok=%v, want website", info, ok)
	}
	info, ok = ResolveDeployObject(def, map[string]string{"target": "panel"})
	if !ok || !info.Singleton || info.Kind != "panel" {
		t.Fatalf("panel mode = %#v ok=%v, want singleton panel", info, ok)
	}
}

func TestResolveDeployObjectLegacyFallback(t *testing.T) {
	// 旧插件没有 object_rules：保留历史兼容逻辑，至少一个版本。
	baota := ProviderDef{
		Value: "baota",
		DeployFields: []FieldDef{
			selectorField(),
			{Key: "sites", Type: "text", Multiple: true, ShowIf: &Condition{Key: "target", Values: []string{"site", "docker"}}},
		},
	}
	info, ok := ResolveDeployObject(baota, map[string]string{"target": "docker"})
	if !ok || info.Field != "sites" || !info.Multiple || info.Fallback || info.Kind != "site" {
		t.Fatalf("legacy baota docker = %#v ok=%v", info, ok)
	}
	info, ok = ResolveDeployObject(baota, map[string]string{"target": "panel"})
	if !ok || !info.Singleton {
		t.Fatalf("legacy baota panel = %#v ok=%v, want singleton", info, ok)
	}

	onePanel := ProviderDef{
		Value:        "1panel",
		DeployFields: []FieldDef{{Key: "website", Type: "text"}},
	}
	info, ok = ResolveDeployObject(onePanel, map[string]string{"target": "site"})
	if !ok || info.Field != "website" || info.Kind != "site" {
		t.Fatalf("legacy 1panel = %#v ok=%v", info, ok)
	}

	safeline := ProviderDef{Value: "safeline"}
	if _, ok := ResolveDeployObject(safeline, map[string]string{"target": "waf"}); ok {
		t.Fatal("legacy safeline waf must not be treated as deployment object")
	}
	if info, ok := ResolveDeployObject(safeline, map[string]string{"target": "portal"}); !ok || !info.Singleton {
		t.Fatalf("legacy safeline portal = %#v ok=%v, want singleton", info, ok)
	}
}

func TestResolveDeployObjectFieldNameHeuristic(t *testing.T) {
	def := ProviderDef{
		Value:        "thirdparty",
		DeployFields: []FieldDef{{Key: "website_name", Type: "text"}},
	}
	info, ok := ResolveDeployObject(def, map[string]string{})
	if !ok || info.Field != "website_name" || info.Kind != "" {
		t.Fatalf("heuristic = %#v ok=%v, want website_name", info, ok)
	}
}

func TestMergeDeployObjectPlanPrefersDeclaredField(t *testing.T) {
	def := ProviderDef{
		Value:        "qiniu",
		DeployFields: []FieldDef{{Key: "domains", Type: "text", Multiple: true}},
		ObjectRules: []DeployObjectRule{
			{Field: "domains", Multiple: true, Fallback: true, Kind: "domain"},
		},
	}
	info, ok := ResolveDeployObject(def, nil)
	if !ok {
		t.Fatal("declared rule was not resolved")
	}
	merged := MergeDeployObjectPlan(def, info, "websites", false)
	if merged.Field != "domains" || merged.Kind != "domain" {
		t.Fatalf("declared field was overwritten by plan: %#v", merged)
	}

	legacy := ProviderDef{
		Value:        "thirdparty",
		DeployFields: []FieldDef{{Key: "sites", Type: "text"}},
	}
	info, ok = ResolveDeployObject(legacy, map[string]string{})
	if !ok || info.Field != "sites" {
		t.Fatalf("legacy heuristic = %#v ok=%v", info, ok)
	}
	merged = MergeDeployObjectPlan(legacy, info, "websites", true)
	if merged.Field != "websites" || !merged.Multiple {
		t.Fatalf("legacy plan refinement = %#v, want websites/multiple", merged)
	}
}
