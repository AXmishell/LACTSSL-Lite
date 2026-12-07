package deployplugin

import (
	"encoding/json"
	"testing"

	contract "lactssl/internal/plugin/sdk/contract"
)

func objectRuleManifest() Manifest {
	return Manifest{
		Schema:  contract.Schema,
		Kind:    string(contract.KindDeploy),
		ID:      "rules",
		Name:    "Rules",
		Version: "1.0.0",
		Runtime: contract.RuntimeLua,
		Interfaces: []contract.InterfaceRef{
			{Name: contract.InterfaceDeployer, Version: "1", Methods: []string{"deploy"}},
		},
		Metadata: json.RawMessage(`{"deployers":[{"id":"rules"}]}`),
		Deployers: []ManifestDeployer{
			{
				ID:   "rules",
				Name: "Rules",
				DeployFields: []ManifestField{
					{Key: "target", Type: "select"},
					{Key: "sites", Type: "text"},
				},
				ObjectRules: []ManifestObjectRule{
					{
						Field:    "sites",
						Multiple: true,
						Fallback: true,
						Kind:     "site",
						ShowIf:   &ManifestCondition{Key: "target", Value: "site"},
					},
					{
						Singleton: true,
						Kind:      "panel",
						ShowIf:    &ManifestCondition{Key: "target", Value: "panel"},
					},
				},
			},
		},
	}
}

func TestNormalizeV2ManifestObjectRules(t *testing.T) {
	manifest := Manifest{
		Schema:  contract.Schema,
		Kind:    string(contract.KindDeploy),
		ID:      "rules",
		Name:    "Rules",
		Version: "1.0.0",
		Runtime: contract.RuntimeLua,
		Interfaces: []contract.InterfaceRef{
			{Name: contract.InterfaceDeployer, Version: "1", Methods: []string{"deploy"}},
		},
		Metadata: json.RawMessage(`{"deployers":[{
			"id":"rules",
			"name":"Rules",
			"deploy_fields":[{"key":"target","type":"select"},{"key":"sites","type":"text"}],
			"object_rules":[{"field":"sites","multiple":true,"fallback":true,"kind":"site","show_if":{"key":"target","value":"site"}}]
		}]}`),
	}
	if err := manifest.NormalizeV2(); err != nil {
		t.Fatalf("NormalizeV2() error = %v", err)
	}
	if len(manifest.Deployers) != 1 || len(manifest.Deployers[0].ObjectRules) != 1 {
		t.Fatalf("NormalizeV2() deployers = %#v, want one object rule", manifest.Deployers)
	}
	rule := manifest.Deployers[0].ObjectRules[0]
	if rule.Field != "sites" || !rule.Multiple || !rule.Fallback || rule.Kind != "site" || rule.ShowIf == nil || rule.ShowIf.Value != "site" {
		t.Fatalf("decoded object rule = %#v", rule)
	}
	if err := validateManifest(manifest); err != nil {
		t.Fatalf("validateManifest() error = %v", err)
	}
}

func TestValidateManifestObjectRules(t *testing.T) {
	if err := validateManifest(objectRuleManifest()); err != nil {
		t.Fatalf("validateManifest() error = %v", err)
	}
}

func TestValidateManifestObjectRulesRejectsInvalidRules(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*ManifestDeployer)
	}{
		{
			name: "unknown field",
			mutate: func(deployer *ManifestDeployer) {
				deployer.ObjectRules[0].Field = "missing"
			},
		},
		{
			name: "field and singleton",
			mutate: func(deployer *ManifestDeployer) {
				deployer.ObjectRules[0].Singleton = true
			},
		},
		{
			name: "invalid kind",
			mutate: func(deployer *ManifestDeployer) {
				deployer.ObjectRules[0].Kind = "wildcard"
			},
		},
		{
			name: "unknown show_if key",
			mutate: func(deployer *ManifestDeployer) {
				deployer.ObjectRules[0].ShowIf = &ManifestCondition{Key: "missing", Value: "site"}
			},
		},
		{
			name: "empty field",
			mutate: func(deployer *ManifestDeployer) {
				deployer.ObjectRules[0].Field = ""
			},
		},
		{
			name: "duplicate rule",
			mutate: func(deployer *ManifestDeployer) {
				deployer.ObjectRules = append(deployer.ObjectRules, deployer.ObjectRules[0])
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			manifest := objectRuleManifest()
			test.mutate(&manifest.Deployers[0])
			if err := validateManifest(manifest); err == nil {
				t.Fatal("validateManifest() accepted invalid object rule")
			}
		})
	}
}

func TestValidateManifestObjectRulesLimit(t *testing.T) {
	manifest := objectRuleManifest()
	deployer := &manifest.Deployers[0]
	deployer.ObjectRules = make([]ManifestObjectRule, maxObjectRules+1)
	for index := range deployer.ObjectRules {
		deployer.ObjectRules[index] = ManifestObjectRule{Singleton: true, Kind: "panel"}
	}
	if err := validateManifest(manifest); err == nil {
		t.Fatal("validateManifest() accepted too many object rules")
	}
}
