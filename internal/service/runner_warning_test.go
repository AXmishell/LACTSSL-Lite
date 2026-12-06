package service

import (
	"reflect"
	"testing"
)

func TestAppendWarningOnce(t *testing.T) {
	warnings := []string{"first"}
	warnings = appendWarningOnce(warnings, "second")
	warnings = appendWarningOnce(warnings, "second")
	warnings = appendWarningOnce(warnings, "  ")
	want := []string{"first", "second"}
	if !reflect.DeepEqual(warnings, want) {
		t.Fatalf("appendWarningOnce = %#v, want %#v", warnings, want)
	}
}
