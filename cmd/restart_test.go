package main

import "testing"

func TestRestartManagerUsesExplicitOverride(t *testing.T) {
	t.Setenv(externalRestartEnv, "supervisord")
	if got := restartManager(); got != "supervisord" {
		t.Fatalf("restartManager() = %q, want supervisord", got)
	}
}
