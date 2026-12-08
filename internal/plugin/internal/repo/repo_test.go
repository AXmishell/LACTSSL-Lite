package pluginrepo

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"lactssl/internal/i18n"
)

// hashBytes 返回内容的十六进制 SHA-256。
func hashBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// luaWithCompanions 构造带首行配套哈希注释的 Lua 内容。
func luaWithCompanions(files map[string]string) []byte {
	data, err := json.Marshal(files)
	if err != nil {
		panic(err)
	}
	return []byte(FilesCommentPrefix + string(data) + "\nreturn {}\n")
}

// indexJSON 把索引编码为 JSON。
func indexJSON(t *testing.T, index Index) []byte {
	t.Helper()
	data, err := json.Marshal(index)
	if err != nil {
		t.Fatalf("marshal index: %v", err)
	}
	return data
}

// testEntry 返回一个最小合法条目。
func testEntry() Entry {
	return Entry{
		Kind:    "dns",
		ID:      "example",
		Version: "1.0.0",
		Name:    "Example",
		Path:    "main/dns/example/example.lua",
		Lua:     "example.lua",
		SHA256:  hashBytes([]byte("lua")),
	}
}

// repoServer 返回按路径提供内容的测试服务器。
func repoServer(t *testing.T, files map[string][]byte) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/")
		data, ok := files[name]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(data)
	}))
	t.Cleanup(server.Close)
	return server
}

func TestEmbeddedIndex(t *testing.T) {
	index, err := Embedded()
	if err != nil {
		t.Fatalf("Embedded() error = %v", err)
	}
	if index.Schema != Schema {
		t.Fatalf("Embedded() schema = %d, want %d", index.Schema, Schema)
	}
	if len(index.Plugins) == 0 {
		t.Fatal("Embedded() returned no plugins")
	}
}

func TestParseValidIndex(t *testing.T) {
	entry := testEntry()
	index := Index{
		Schema:  Schema,
		BaseURL: "https://example.com/plugins/",
		Plugins: []Entry{entry},
	}
	parsed, err := Parse(indexJSON(t, index))
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if parsed.Schema != Schema || len(parsed.Plugins) != 1 {
		t.Fatalf("unexpected parsed index: %+v", parsed)
	}
	if parsed.Plugins[0].SHA256 != entry.SHA256 {
		t.Fatalf("lua hash not preserved: %+v", parsed.Plugins[0])
	}
}

func TestParseRejectsInvalidEntries(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Index)
		want   string
	}{
		{
			name:   "unsupported schema",
			mutate: func(index *Index) { index.Schema = Schema + 1 },
			want:   "plugin.repo.schema_unsupported",
		},
		{
			name:   "unknown kind",
			mutate: func(index *Index) { index.Plugins[0].Kind = "other" },
			want:   "plugin.repo.invalid_kind",
		},
		{
			name:   "invalid id",
			mutate: func(index *Index) { index.Plugins[0].ID = "Bad ID" },
			want:   "plugin.repo.invalid_id",
		},
		{
			name:   "invalid sha256",
			mutate: func(index *Index) { index.Plugins[0].SHA256 = "ABC" },
			want:   "plugin.repo.index_invalid",
		},
		{
			name:   "path traversal",
			mutate: func(index *Index) { index.Plugins[0].Path = "../example.lua" },
			want:   "plugin.repo.index_invalid",
		},
		{
			name:   "absolute path",
			mutate: func(index *Index) { index.Plugins[0].Path = "/main/dns/example/example.lua" },
			want:   "plugin.repo.index_invalid",
		},
		{
			name:   "lua basename mismatch",
			mutate: func(index *Index) { index.Plugins[0].Lua = "other.lua" },
			want:   "plugin.repo.index_invalid",
		},
		{
			name: "duplicate plugin",
			mutate: func(index *Index) {
				index.Plugins = append(index.Plugins, index.Plugins[0])
			},
			want: "plugin.repo.duplicate_plugin",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			index := Index{Schema: Schema, Plugins: []Entry{testEntry()}}
			tc.mutate(&index)
			_, err := Parse(indexJSON(t, index))
			if err == nil {
				t.Fatalf("Parse() succeeded, want error %s", tc.want)
			}
			if key := errorKey(err); key != tc.want {
				t.Fatalf("Parse() error key = %q, want %q", key, tc.want)
			}
		})
	}
}

func TestParseRejectsCompanionFilesField(t *testing.T) {
	// 索引 schema 3 只允许 Lua 哈希；旧版 files 字段必须被拒绝，
	// 配套文件哈希只能来自 Lua 首行注释。
	data := []byte(`{
		"schema": 3,
		"plugins": [{
			"kind": "dns",
			"id": "example",
			"version": "1.0.0",
			"path": "main/dns/example/example.lua",
			"lua": "example.lua",
			"sha256": "` + strings.Repeat("a", 64) + `",
			"files": {"plugin.json": "` + strings.Repeat("b", 64) + `"}
		}]
	}`)
	if _, err := Parse(data); err == nil {
		t.Fatal("Parse() accepted a files field, want error")
	}
}

func TestDownload(t *testing.T) {
	luaPath := "repo/main/dns/example/example.lua"
	pluginPath := "repo/main/dns/example/plugin.json"
	i18nPath := "repo/main/dns/example/i18n.json"

	validLua := luaWithCompanions(map[string]string{
		"plugin.json": hashBytes([]byte("plugin")),
		"i18n.json":   hashBytes([]byte("i18n")),
	})
	noCommentLua := []byte("return {}\n")
	tamperedCommentLua := luaWithCompanions(map[string]string{
		"plugin.json": hashBytes([]byte("wrong")),
		"i18n.json":   hashBytes([]byte("i18n")),
	})

	entryFor := func(lua []byte) Entry {
		entry := testEntry()
		entry.SHA256 = hashBytes(lua)
		return entry
	}
	validEntry := entryFor(validLua)
	hashMismatchEntry := validEntry
	hashMismatchEntry.SHA256 = hashBytes([]byte("different"))
	tamperedCommentEntry := entryFor(tamperedCommentLua)
	missingCommentEntry := entryFor(noCommentLua)

	cases := []struct {
		name      string
		files     map[string][]byte
		entry     Entry
		wantErr   string
		wantFiles int
	}{
		{
			name: "success",
			files: map[string][]byte{
				luaPath:    validLua,
				pluginPath: []byte("plugin"),
				i18nPath:   []byte("i18n"),
			},
			entry:     validEntry,
			wantFiles: 3,
		},
		{
			name: "lua hash mismatch",
			files: map[string][]byte{
				luaPath: validLua,
			},
			entry:   hashMismatchEntry,
			wantErr: "plugin.repo.hash_mismatch",
		},
		{
			name: "companion download hash mismatch",
			files: map[string][]byte{
				luaPath:    validLua,
				pluginPath: []byte("tampered"),
				i18nPath:   []byte("i18n"),
			},
			entry:   validEntry,
			wantErr: "plugin.repo.companion_hash_mismatch",
		},
		{
			name: "tampered companion comment",
			files: map[string][]byte{
				luaPath:    tamperedCommentLua,
				pluginPath: []byte("plugin"),
				i18nPath:   []byte("i18n"),
			},
			entry:   tamperedCommentEntry,
			wantErr: "plugin.repo.companion_hash_mismatch",
		},
		{
			name: "missing companion comment",
			files: map[string][]byte{
				luaPath: noCommentLua,
			},
			entry:   missingCommentEntry,
			wantErr: "plugin.repo.companion_missing",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := repoServer(t, tc.files)
			result, err := Download(context.Background(), tc.entry, DownloadOptions{
				IndexURL:     server.URL + "/plugins.json",
				IndexBaseURL: server.URL + "/repo/",
			})
			if tc.wantErr != "" {
				if err == nil {
					t.Fatalf("Download() succeeded, want error %s", tc.wantErr)
				}
				if key := errorKey(err); key != tc.wantErr {
					t.Fatalf("Download() error key = %q, want %q", key, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Download() error = %v", err)
			}
			if len(result.Files) != tc.wantFiles {
				t.Fatalf("Download() files = %d, want %d", len(result.Files), tc.wantFiles)
			}
			if _, ok := result.Files[tc.entry.Lua]; !ok {
				t.Fatalf("Download() missing lua %q", tc.entry.Lua)
			}
			if result.LuaFile != tc.entry.Lua {
				t.Fatalf("Download() LuaFile = %q, want %q", result.LuaFile, tc.entry.Lua)
			}
		})
	}
}

// TestDownloadNormalizesCRLF 校验下载源使用 CRLF 时，按 LF 规范化后的
// 内容哈希仍能与索引一致；Windows 工作区与 Git/CI 检出的换行差异不会影响安装。
func TestDownloadNormalizesCRLF(t *testing.T) {
	companionLF := []byte("{\n  \"value\": \"example\"\n}\n")
	luaLF := luaWithCompanions(map[string]string{
		"plugin.json": hashBytes(companionLF),
	})
	luaCRLF := bytes.ReplaceAll(luaLF, []byte("\n"), []byte("\r\n"))
	pluginCRLF := bytes.ReplaceAll(companionLF, []byte("\n"), []byte("\r\n"))
	entry := testEntry()
	entry.SHA256 = hashBytes(luaLF)

	server := repoServer(t, map[string][]byte{
		"repo/main/dns/example/example.lua": luaCRLF,
		"repo/main/dns/example/plugin.json": pluginCRLF,
	})
	result, err := Download(context.Background(), entry, DownloadOptions{
		IndexURL:     server.URL + "/plugins.json",
		IndexBaseURL: server.URL + "/repo/",
	})
	if err != nil {
		t.Fatalf("Download() error = %v", err)
	}
	if !bytes.Equal(Canonicalize(result.Files["plugin.json"]), companionLF) {
		t.Fatalf("Canonicalize() did not normalize companion: %q", result.Files["plugin.json"])
	}
}

// TestDownloadOfficialPlugin 使用仓库中真实的插件目录验证索引、Lua 哈希、
// 配套文件哈希与下载校验整条链路，防止索引与 plugins/main 漂移。
func TestDownloadOfficialPlugin(t *testing.T) {
	index, err := Embedded()
	if err != nil {
		t.Fatalf("Embedded() error = %v", err)
	}
	entry, ok := Find(index, "dns", "gandi")
	if !ok {
		t.Fatal("embedded index is missing dns/gandi")
	}
	server := httptest.NewServer(http.FileServer(http.Dir("../../../../plugins")))
	t.Cleanup(server.Close)
	result, err := Download(context.Background(), entry, DownloadOptions{
		IndexURL:     server.URL + "/plugins.json",
		IndexBaseURL: server.URL + "/",
	})
	if err != nil {
		t.Fatalf("Download() error = %v", err)
	}
	companions, err := ExtractFiles(result.Files[entry.Lua])
	if err != nil {
		t.Fatalf("ExtractFiles() error = %v", err)
	}
	if len(result.Files) != len(companions)+1 {
		t.Fatalf("Download() files = %d, want %d", len(result.Files), len(companions)+1)
	}
	if _, ok := result.Files[entry.Lua]; !ok {
		t.Fatalf("Download() missing lua %q", entry.Lua)
	}
}

func TestDownloadUsesConfiguredDownloadURLs(t *testing.T) {
	lua := luaWithCompanions(nil)
	entry := testEntry()
	entry.SHA256 = hashBytes(lua)
	server := repoServer(t, map[string][]byte{
		"repo/main/dns/example/example.lua": lua,
	})
	result, err := Download(context.Background(), entry, DownloadOptions{
		IndexURL:     server.URL + "/plugins.json",
		IndexBaseURL: "https://unreachable.invalid/plugins/",
		DownloadURLs: []string{server.URL + "/repo/"},
	})
	if err != nil {
		t.Fatalf("Download() error = %v", err)
	}
	if _, ok := result.Files[entry.Lua]; !ok {
		t.Fatalf("Download() missing lua %q", entry.Lua)
	}
}

func TestDownloadRejectsHTTPDownloadURLForHTTPSIndex(t *testing.T) {
	_, err := Download(context.Background(), testEntry(), DownloadOptions{
		IndexURL:     "https://example.com/plugins.json",
		DownloadURLs: []string{"http://example.com/plugins/"},
	})
	if err == nil {
		t.Fatal("Download() succeeded, want error")
	}
	if key := errorKey(err); key != "plugin.repo.asset_http_forbidden" {
		t.Fatalf("Download() error key = %q, want %q", key, "plugin.repo.asset_http_forbidden")
	}
}

func TestDownloadRejectsHTTPBaseForHTTPSIndex(t *testing.T) {
	_, err := Download(context.Background(), testEntry(), DownloadOptions{
		IndexURL:     "https://example.com/plugins.json",
		IndexBaseURL: "http://example.com/plugins/",
	})
	if err == nil {
		t.Fatal("Download() succeeded, want error")
	}
	if key := errorKey(err); key != "plugin.repo.asset_http_forbidden" {
		t.Fatalf("Download() error key = %q, want %q", key, "plugin.repo.asset_http_forbidden")
	}
}

func TestFetchRejectsNonHTTP(t *testing.T) {
	for _, raw := range []string{"file:///tmp/plugins.json", "ftp://example.com/plugins.json", ""} {
		if _, err := Fetch(context.Background(), raw); err == nil {
			t.Fatalf("Fetch(%q) succeeded, want error", raw)
		}
	}
}

// errorKey 提取可翻译错误的 key；非 i18n 错误返回空串。
func errorKey(err error) string {
	var localized *i18n.Error
	if errors.As(err, &localized) {
		return localized.Key
	}
	return ""
}
