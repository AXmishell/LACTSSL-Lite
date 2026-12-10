// Package pluginrepo 实现官方插件仓库索引的解析、拉取与文件下载校验。
//
// 索引 schema 3 只描述每个插件目录中的 Lua 及其 SHA-256；安装时只校验
// Lua 文件的哈希，配套文件（plugin.json / i18n.json / icon）按固定文件名
// 下载，不参与哈希校验。
package pluginrepo

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"

	"lactssl/internal/i18n"
)

const (
	// DefaultIndexURL 是官方插件仓库索引地址。
	DefaultIndexURL = "https://mirrors.gpcn.cc/LACTSSL/plugins.json"
	// DefaultDownloadURL 是官方插件文件的首选下载基地址。
	DefaultDownloadURL = "https://mirrors.gpcn.cc/LACTSSL"
	// Schema 是当前支持的索引版本。
	Schema = 3
)

// defaultDownloadURLs 是未配置下载地址时按顺序尝试的官方下载基地址。
// 镜像排在首位，jsDelivr 作为备用地址。
var defaultDownloadURLs = []string{
	DefaultDownloadURL,
	"https://cdn.jsdelivr.net/gh/AXmishell/LACTSSL-Lite@main/plugins",
}

// DefaultDownloadURLs 返回一份官方默认下载基地址列表副本。
func DefaultDownloadURLs() []string {
	return append([]string(nil), defaultDownloadURLs...)
}

const (
	// maxIndexBytes 限制索引大小，避免误拉大文件耗尽内存。
	maxIndexBytes = 4 << 20
	// maxCompanionBytes 是单个配套文件的默认大小上限。
	maxCompanionBytes int64 = 2 << 20
	// fetchTimeout 是单次 HTTP 请求的超时时间。
	fetchTimeout = 20 * time.Second
	// maxEntries 限制索引中的插件数量。
	maxEntries = 1000
)

// companionFiles 是仓库安装时尝试下载的配套文件。
// 配套文件不参与哈希校验，缺失时静默跳过。
var companionFiles = []string{
	"plugin.json",
	"i18n.json",
	"icon.svg",
	"icon.png",
	"icon.webp",
}

var (
	kindPattern   = regexp.MustCompile(`^(dns|deploy|notify)$`)
	idPattern     = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,127}$`)
	sha256Pattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
	// errFileNotFound 表示候选下载地址返回 404/410，尝试下一个地址即可。
	errFileNotFound = errors.New("plugin file not found")
)

// Index 是插件仓库索引。
type Index struct {
	Schema      int     `json:"schema"`
	BaseURL     string  `json:"base_url,omitempty"`
	Description string  `json:"description,omitempty"`
	Plugins     []Entry `json:"plugins"`
}

// Entry 描述索引中的单个插件。
// 索引只保存 Lua 哈希；配套文件不参与哈希校验。
type Entry struct {
	Kind    string `json:"kind"`
	ID      string `json:"id"`
	Version string `json:"version"`
	Name    string `json:"name,omitempty"`
	Path    string `json:"path"`
	Lua     string `json:"lua"`
	SHA256  string `json:"sha256"`
}

// DownloadOptions 控制一次插件下载。
type DownloadOptions struct {
	IndexURL     string   // 用户配置的索引地址，用于推导下载基地址
	IndexBaseURL string   // 索引声明的 base_url
	DownloadURLs []string // 用户配置的下载基地址，按顺序尝试
	MaxFileBytes int64    // <=0 时默认 2<<20
}

// DownloadResult 是一次下载的产物。
type DownloadResult struct {
	Files   map[string][]byte // 文件名（含 lua）-> 内容
	LuaFile string
	BaseURL string
}

// Parse 解析并校验索引内容。
func Parse(data []byte) (Index, error) {
	var index Index
	decoder := json.NewDecoder(bytes.NewReader(data))
	// 索引 schema 3 只保存 Lua 哈希；拒绝 files 等未知字段，避免把
	// 配套文件哈希重新引入索引。配套文件不参与哈希校验。
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&index); err != nil {
		return Index{}, i18n.E("plugin.repo.index_parse_failed", "error", err.Error())
	}
	if index.Schema != Schema {
		return Index{}, i18n.E("plugin.repo.schema_unsupported", "version", index.Schema)
	}
	if len(index.Plugins) > maxEntries {
		return Index{}, i18n.E("plugin.repo.entry_limit", "count", len(index.Plugins), "limit", maxEntries)
	}
	seen := make(map[string]bool, len(index.Plugins))
	for _, entry := range index.Plugins {
		if !kindPattern.MatchString(entry.Kind) {
			return Index{}, i18n.E("plugin.repo.invalid_kind", "kind", entry.Kind)
		}
		if !idPattern.MatchString(entry.ID) {
			return Index{}, i18n.E("plugin.repo.invalid_id", "id", entry.ID)
		}
		key := entry.Kind + "/" + entry.ID
		if seen[key] {
			return Index{}, i18n.E("plugin.repo.duplicate_plugin", "plugin", key)
		}
		seen[key] = true
		if !sha256Pattern.MatchString(entry.SHA256) {
			return Index{}, indexInvalid("插件 %s 的 sha256 非法", key)
		}
		if err := validateEntryPath(entry); err != nil {
			return Index{}, err
		}
	}
	return index, nil
}

// validateEntryPath 校验 Lua 路径为干净的相对 slash 路径。
func validateEntryPath(entry Entry) error {
	p := strings.TrimSpace(entry.Path)
	if p == "" || p == "." || strings.HasPrefix(p, "/") || strings.Contains(p, "\\") {
		return indexInvalid("插件 %s/%s 的 path 非法: %s", entry.Kind, entry.ID, entry.Path)
	}
	if path.Clean(p) != p {
		return indexInvalid("插件 %s/%s 的 path 不是干净路径: %s", entry.Kind, entry.ID, entry.Path)
	}
	for _, segment := range strings.Split(p, "/") {
		if segment == ".." {
			return indexInvalid("插件 %s/%s 的 path 不能包含 ..: %s", entry.Kind, entry.ID, entry.Path)
		}
	}
	if !strings.HasSuffix(strings.ToLower(p), ".lua") {
		return indexInvalid("插件 %s/%s 的 path 必须以 .lua 结尾", entry.Kind, entry.ID)
	}
	if entry.Lua == "" || path.Base(p) != entry.Lua {
		return indexInvalid("插件 %s/%s 的 lua 与 path 不一致", entry.Kind, entry.ID)
	}
	return nil
}

func indexInvalid(format string, args ...any) error {
	return i18n.E("plugin.repo.index_invalid", "error", fmt.Sprintf(format, args...))
}

// Fetch 拉取并解析索引。仅支持 http/https，最多读取 4 MB。
func Fetch(ctx context.Context, indexURL string) (Index, error) {
	return FetchVerified(ctx, indexURL, "")
}

// FetchVerified 拉取并解析索引，并在 expectedSHA256 非空时校验索引文件哈希。
// 哈希按 LF 规范化后的内容计算，与 Lua 文件哈希规则保持一致。
func FetchVerified(ctx context.Context, indexURL, expectedSHA256 string) (Index, error) {
	raw := strings.TrimSpace(indexURL)
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return Index{}, i18n.E("plugin.repo.index_invalid", "error", "索引地址必须是 http/https URL")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return Index{}, i18n.E("plugin.repo.index_invalid", "error", err.Error())
	}
	client := &http.Client{Timeout: fetchTimeout}
	resp, err := client.Do(req)
	if err != nil {
		return Index{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Index{}, fmt.Errorf("拉取插件仓库索引失败: HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxIndexBytes+1))
	if err != nil {
		return Index{}, err
	}
	if len(data) > maxIndexBytes {
		return Index{}, i18n.E("plugin.repo.index_too_large")
	}
	if want := strings.ToLower(strings.TrimSpace(expectedSHA256)); want != "" {
		actual := sha256Hex(data)
		if actual != want {
			return Index{}, i18n.E("plugin.repo.index_hash_mismatch",
				"expected", want, "actual", actual)
		}
	}
	return Parse(data)
}

// Find 按 kind/id 查找插件条目。
func Find(index Index, kind, id string) (Entry, bool) {
	for _, entry := range index.Plugins {
		if entry.Kind == kind && entry.ID == id {
			return entry, true
		}
	}
	return Entry{}, false
}

// Download 下载并校验插件 Lua，同时按固定文件名尝试下载配套文件。
// 只有 Lua 文件会与索引中的 SHA-256 比对；配套文件不做哈希校验。
func Download(ctx context.Context, entry Entry, opts DownloadOptions) (DownloadResult, error) {
	maxBytes := opts.MaxFileBytes
	if maxBytes <= 0 {
		maxBytes = maxCompanionBytes
	}
	bases, err := candidateBases(opts)
	if err != nil {
		return DownloadResult{}, err
	}
	if len(bases) == 0 {
		return DownloadResult{}, i18n.E("plugin.repo.asset_scheme_unsupported")
	}

	var lua []byte
	chosen := ""
	hashMismatch := false
	var lastErr error
	for _, base := range bases {
		data, err := fetchFile(ctx, base+entry.Path, maxBytes)
		if err != nil {
			lastErr = err
			continue
		}
		if !matchesSHA256(data, entry.SHA256) {
			hashMismatch = true
			continue
		}
		lua = data
		chosen = base
		break
	}
	if lua == nil {
		if hashMismatch || lastErr == nil {
			return DownloadResult{}, i18n.E("plugin.repo.hash_mismatch", "plugin", entry.ID)
		}
		return DownloadResult{}, lastErr
	}

	files := make(map[string][]byte, len(companionFiles)+1)
	files[entry.Lua] = lua
	dir := path.Dir(entry.Path)
	for _, name := range companionFiles {
		data, found, err := downloadCompanion(ctx, bases, dir+"/"+name, maxBytes)
		if err != nil {
			return DownloadResult{}, err
		}
		if !found {
			continue
		}
		files[name] = data
	}
	return DownloadResult{Files: files, LuaFile: entry.Lua, BaseURL: chosen}, nil
}

// downloadCompanion 依次尝试候选基地址下载配套文件。
// 所有地址都返回 404/410 时视为文件不存在，返回 found=false；
// 其他网络错误会终止下载，避免把临时故障当成文件缺失。
func downloadCompanion(ctx context.Context, bases []string, rel string, maxBytes int64) ([]byte, bool, error) {
	notFound := true
	var lastErr error
	for _, base := range bases {
		data, err := fetchFile(ctx, base+rel, maxBytes)
		if err != nil {
			if errors.Is(err, errFileNotFound) {
				continue
			}
			notFound = false
			lastErr = err
			continue
		}
		return data, true, nil
	}
	if lastErr != nil {
		return nil, false, lastErr
	}
	if notFound {
		return nil, false, nil
	}
	return nil, false, lastErr
}

// candidateBases 生成有序去重的候选下载基地址。
func candidateBases(opts DownloadOptions) ([]string, error) {
	httpsIndex := false
	if u, err := url.Parse(strings.TrimSpace(opts.IndexURL)); err == nil && u.Scheme == "https" {
		httpsIndex = true
	}
	seen := make(map[string]bool)
	out := make([]string, 0, 4)
	var addErr error
	add := func(raw string) {
		if addErr != nil {
			return
		}
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			addErr = i18n.E("plugin.repo.asset_scheme_unsupported")
			return
		}
		if httpsIndex && u.Scheme != "https" {
			// HTTPS 索引禁止降级到 HTTP 资产。
			addErr = i18n.E("plugin.repo.asset_http_forbidden")
			return
		}
		if !strings.HasSuffix(u.Path, "/") {
			u.Path += "/"
		}
		u.RawQuery = ""
		u.Fragment = ""
		base := u.String()
		if seen[base] {
			return
		}
		seen[base] = true
		out = append(out, base)
	}
	for _, raw := range opts.DownloadURLs {
		add(raw)
	}
	add(opts.IndexBaseURL)
	add(indexDirBase(opts.IndexURL))
	if addErr != nil {
		return nil, addErr
	}
	return out, nil
}

// indexDirBase 返回索引地址所在目录，用作下载基地址。
func indexDirBase(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	u.Path = path.Dir(u.Path) + "/"
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

// fetchFile 下载单个文件并限制大小。
func fetchFile(ctx context.Context, rawURL string, maxBytes int64) ([]byte, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, i18n.E("plugin.repo.asset_scheme_unsupported")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: fetchTimeout}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone {
		return nil, errFileNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("下载插件文件失败: HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("插件文件超过大小限制")
	}
	return data, nil
}

// matchesSHA256 判断内容摘要是否等于期望值。
// 哈希按 LF 规范化后的内容计算，避免 Windows CRLF 工作区与 CI/Linux 的
// LF 检出产生不同的摘要；下载校验与索引生成使用同一规则。
func matchesSHA256(data []byte, want string) bool {
	return sha256Hex(data) == strings.ToLower(strings.TrimSpace(want))
}

// sha256Hex 返回内容按 LF 规范化后的 SHA-256 十六进制值。
func sha256Hex(data []byte) string {
	sum := sha256.Sum256(Canonicalize(data))
	return hex.EncodeToString(sum[:])
}

// normalizeIndexSHA256 解析哈希文件内容，兼容 sha256sum 的 "<hash>  <name>" 格式。
func normalizeIndexSHA256(raw string) string {
	fields := strings.Fields(raw)
	if len(fields) == 0 {
		return ""
	}
	value := strings.ToLower(fields[0])
	if !sha256Pattern.MatchString(value) {
		return ""
	}
	return value
}

// Canonicalize 把 CRLF 规范化为 LF。
// 安装时也用它写盘，确保落盘文件的摘要与索引一致。
func Canonicalize(data []byte) []byte {
	return bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
}
