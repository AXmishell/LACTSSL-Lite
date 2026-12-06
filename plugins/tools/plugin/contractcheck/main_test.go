package main

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"lactssl/pluginsdk/contract"
)

func TestCollectFilesPluginLayout(t *testing.T) {
	root := t.TempDir()
	kindDir := filepath.Join(root, "dns")
	write := func(path string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("return {}\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	alpha := filepath.Join(kindDir, "alpha", "alpha.lua")
	beta := filepath.Join(kindDir, "beta", "beta.lua")
	legacy := filepath.Join(kindDir, "legacy.lua")
	gamma := filepath.Join(kindDir, "gamma", "gamma.lua")
	write(alpha)
	write(beta)
	write(legacy)
	write(gamma)
	write(filepath.Join(kindDir, "alpha", "plugin.json"))
	write(filepath.Join(kindDir, "alpha", "nested", "ignored.lua"))

	got, err := collectFiles(kindDir, []string{filepath.Join(kindDir, "gamma"), alpha})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{alpha, beta, gamma, legacy}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("collectFiles() = %v, want %v", got, want)
	}
}

func TestMissingMethods(t *testing.T) {
	tests := []struct {
		name        string
		manifest    contract.Manifest
		implemented []string
		want        []string
	}{
		{
			name: "回退到契约必需方法",
			manifest: contract.Manifest{
				Interfaces: []contract.InterfaceRef{{Name: contract.InterfaceDNSProvider}},
			},
			implemented: []string{"present"},
			want:        []string{"dns.provider.cleanup"},
		},
		{
			name: "全部实现",
			manifest: contract.Manifest{
				Interfaces: []contract.InterfaceRef{{Name: contract.InterfaceDNSProvider}},
			},
			implemented: []string{"present", "cleanup"},
			want:        nil,
		},
		{
			name: "使用清单显式声明的方法",
			manifest: contract.Manifest{
				Interfaces: []contract.InterfaceRef{{
					Name:    contract.InterfaceDeployer,
					Methods: []string{"deploy"},
				}},
			},
			implemented: []string{"deploy", "plan"},
			want:        nil,
		},
		{
			name: "忽略空白并去除重复报告",
			manifest: contract.Manifest{
				Interfaces: []contract.InterfaceRef{{
					Name:    contract.InterfaceDeployer,
					Methods: []string{"deploy", "options"},
				}},
			},
			implemented: []string{" deploy "},
			want:        []string{"deployer.options"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := missingMethods(tt.manifest, tt.implemented)
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("missingMethods() = %v, want %v", got, tt.want)
			}
		})
	}
}
