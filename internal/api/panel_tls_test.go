package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestClearHSTSOnDisable(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cases := []struct {
		name     string
		rawURL   string
		enabled  bool
		expected string
	}{
		{name: "https disable clears", rawURL: "https://example.com/", enabled: false, expected: "max-age=0"},
		{name: "http disable leaves empty", rawURL: "http://example.com/", enabled: false, expected: ""},
		{name: "https enable leaves empty", rawURL: "https://example.com/", enabled: true, expected: ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			context, _ := gin.CreateTestContext(recorder)
			context.Request = httptest.NewRequest(http.MethodPut, tc.rawURL, nil)
			server := &Server{}
			server.clearHSTSOnDisable(context, tc.enabled)
			if got := recorder.Header().Get("Strict-Transport-Security"); got != tc.expected {
				t.Fatalf("header = %q, want %q", got, tc.expected)
			}
		})
	}
}
