package outbound

import (
	"net"
	"testing"
)

func TestSanitizeErrorText(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "url path and query redacted",
			in:   "request https://example.com/private/path?token=secret failed",
			want: "request https://example.com/%2A%2A%2A?*** failed",
		},
		{
			name: "token query parameter",
			in:   "send failed: token=supersecret",
			want: "send failed: token=***",
		},
		{
			name: "api key parameter",
			in:   "send failed: api_key=abc123",
			want: "send failed: api_key=***",
		},
		{
			name: "bearer authorization header",
			in:   "request failed: Authorization: Bearer abc.def.ghi",
			want: "request failed: Authorization: Bearer ***",
		},
		{
			name: "telegram bot token",
			in:   "telegram token bot123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw rejected",
			want: "telegram token bot*** rejected",
		},
		{
			name: "empty text",
			in:   "",
			want: "",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := SanitizeErrorText(test.in); got != test.want {
				t.Fatalf("SanitizeErrorText(%q) = %q, want %q", test.in, got, test.want)
			}
		})
	}
}

func TestIsPublicIP(t *testing.T) {
	tests := []struct {
		name string
		ip   string
		want bool
	}{
		{name: "loopback ipv4", ip: "127.0.0.1", want: false},
		{name: "loopback ipv6", ip: "::1", want: false},
		{name: "private 10/8", ip: "10.0.0.1", want: false},
		{name: "private 192.168/16", ip: "192.168.1.1", want: false},
		{name: "private 172.16/12", ip: "172.16.0.1", want: false},
		{name: "link local", ip: "169.254.1.1", want: false},
		{name: "cgnat", ip: "100.64.0.1", want: false},
		{name: "metadata", ip: "169.254.169.254", want: false},
		{name: "unspecified", ip: "0.0.0.0", want: false},
		{name: "public", ip: "1.1.1.1", want: true},
		{name: "public ipv6", ip: "2606:4700:4700::1111", want: true},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ip := net.ParseIP(test.ip)
			if ip == nil {
				t.Fatalf("invalid test IP %q", test.ip)
			}
			if got := isPublicIP(ip); got != test.want {
				t.Fatalf("isPublicIP(%s) = %v, want %v", test.ip, got, test.want)
			}
		})
	}
}
