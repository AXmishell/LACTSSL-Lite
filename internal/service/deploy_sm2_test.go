package service

import (
	"context"
	"testing"

	pluginapi "lactssl/internal/plugin"
)

type fakeSM2Deployer struct {
	source     string
	interfaces []pluginapi.InterfaceRef
}

func (d fakeSM2Deployer) ID() string               { return "fake-sm2" }
func (d fakeSM2Deployer) Aliases() []string        { return nil }
func (d fakeSM2Deployer) Source() pluginapi.Source { return pluginapi.Source(d.source) }
func (d fakeSM2Deployer) Deploy(context.Context, pluginapi.DeployRequest) error {
	return nil
}
func (d fakeSM2Deployer) Info() pluginapi.DeployExternalDeployer {
	return pluginapi.DeployExternalDeployer{ID: d.ID(), Interfaces: d.interfaces}
}

func TestDeployerSupportsSM2(t *testing.T) {
	tests := []struct {
		name     string
		deployer fakeSM2Deployer
		cfg      map[string]string
		want     bool
	}{
		{name: "builtin supports SM2", deployer: fakeSM2Deployer{source: string(pluginapi.SourceBuiltin)}, want: true},
		{name: "plugin without interface falls back", deployer: fakeSM2Deployer{source: string(pluginapi.SourceLua)}, want: false},
		{
			name:     "plugin declaring interface supports SM2",
			deployer: fakeSM2Deployer{source: string(pluginapi.SourceLua), interfaces: []pluginapi.InterfaceRef{{Name: pluginapi.InterfaceSM2Deploy, Version: "1"}}},
			want:     true,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			// accountType 故意使用未注册的 ID，确保判断依赖部署实现本身的接口声明。
			if got := deployerSupportsSM2(test.deployer, "unknown-deployer", test.cfg); got != test.want {
				t.Fatalf("deployerSupportsSM2() = %v, want %v", got, test.want)
			}
		})
	}
}
