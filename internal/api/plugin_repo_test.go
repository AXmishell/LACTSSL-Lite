package api

import "testing"

func TestNormalizeRepoDownloadURLs(t *testing.T) {
	got, err := normalizeRepoDownloadURLs([]string{
		" https://cdn.example.com/plugins ",
		"https://cdn.example.com/plugins/", // 去重
		"http://mirror.example.com/files",
		"",
	})
	if err != nil {
		t.Fatalf("normalizeRepoDownloadURLs() error = %v", err)
	}
	want := []string{
		"https://cdn.example.com/plugins/",
		"http://mirror.example.com/files/",
	}
	if len(got) != len(want) {
		t.Fatalf("normalizeRepoDownloadURLs() = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("normalizeRepoDownloadURLs()[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestNormalizeRepoDownloadURLsDefaults(t *testing.T) {
	got, err := normalizeRepoDownloadURLs(nil)
	if err != nil {
		t.Fatalf("normalizeRepoDownloadURLs() error = %v", err)
	}
	if len(got) != 1 || got[0] == "" {
		t.Fatalf("normalizeRepoDownloadURLs() = %v, want default URL", got)
	}
}

func TestNormalizeRepoDownloadURLsRejectsUnsafe(t *testing.T) {
	cases := [][]string{
		{"ftp://example.com/plugins"},
		{"https://user:pass@example.com/plugins/"},
		{"https://example.com/plugins/?token=1"},
	}
	for _, input := range cases {
		if _, err := normalizeRepoDownloadURLs(input); err == nil {
			t.Fatalf("normalizeRepoDownloadURLs(%v) succeeded, want error", input)
		}
	}
}
