// Package common 提供 DNS / 部署 / 通知三类 Lua 插件共用的目录扫描逻辑。
//
// 三类插件只在 manifest 结构与元数据注册方式上不同，文件安全检查、摘要校验
// 和错误聚合规则完全一致。把这段流程集中后，修一处边界即可覆盖三类插件。
package common

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"lactssl/internal/plugin/internal/runtime/discovery"
)

// Candidate 是通过全部文件检查与 manifest 校验的 Lua 插件脚本。
//
// Name 是 Lua 文件名（例如 cloudflare.lua），也是运行时身份：文件级启停
// 设置、安装记录和摘要缓存都以它作为键。Path 是脚本的真实路径，新目录
// 布局下位于 <pluginDir>/<id>/<id>.lua，兼容布局下直接位于插件目录。
type Candidate[M any] struct {
	Name     string
	Path     string
	Manifest M
	Digest   string
}

// ScanOptions 描述一次目录扫描。M 是各插件类型自己的 manifest 结构。
type ScanOptions[M any] struct {
	Dir             string
	DirLabel        string
	DisabledFiles   []string
	ExpectedDigests map[string]string
	DeclaredSHA256  func(M) string
	Validate        func(M) error
	// Inspect 探测 Lua 脚本的 manifest，扫描命中 .lua 文件时必填。
	Inspect func(path string) (M, error)
	// ManifestCache 可选；按文件摘要缓存 manifest，避免每次重扫都启动子进程。
	ManifestCache *ManifestCache[M]
}

// Inspect 探测单个 Lua 插件脚本，校验文件摘要与 manifest 声明是否一致。
// 上传接口在落盘前调用，三类插件共用同一套校验顺序。
func Inspect[M any](path string, inspect func(string) (M, error), declaredSHA256 func(M) string, validate func(M) error) (M, string, error) {
	var zero M
	manifest, err := inspect(path)
	if err != nil {
		return zero, "", err
	}
	digest, err := discovery.FileSHA256(path)
	if err != nil {
		return zero, "", err
	}
	if declared := declaredSHA256(manifest); declared != "" && !strings.EqualFold(declared, digest) {
		return zero, "", fmt.Errorf("manifest 声明的 sha256 与文件不一致")
	}
	if err := validate(manifest); err != nil {
		return zero, "", err
	}
	return manifest, digest, nil
}

type scanState[M any] struct {
	opts          ScanOptions[M]
	disabledSet   map[string]bool
	candidates    []Candidate[M]
	errs          []string
	disabledFiles []string
}

// Scan 扫描插件目录并返回候选脚本、错误列表和被停用的文件名。
//
// 同时接受两种布局：
//   - 新布局：<dir>/<id>/<id>.lua，每个插件一个目录，目录内必须恰好一个
//     非隐藏的普通 .lua 文件；
//   - 兼容布局：<dir>/<id>.lua，历史版本直接平铺在插件目录下的脚本。
//
// 非 Lua 文件一律直接忽略。目录内出现多个 Lua 脚本、脚本是符号链接或
// 非普通文件时拒绝该目录并给出清晰错误。扫描顺序与失败处理保持稳定：
// 先完整探测，调用方再替换注册表，避免中途失败留下半套插件。组/其他
// 用户可写的文件一律拒绝加载；仓库安装记录中的摘要先于 manifest 执行校验。
func Scan[M any](opts ScanOptions[M]) ([]Candidate[M], []string, []string) {
	state := &scanState[M]{opts: opts}
	entries, err := os.ReadDir(opts.Dir)
	if err != nil {
		if !os.IsNotExist(err) {
			state.errs = append(state.errs, fmt.Sprintf("读取%s失败: %v", opts.DirLabel, err))
		}
		return nil, state.errs, state.disabledFiles
	}

	state.disabledSet = make(map[string]bool, len(opts.DisabledFiles))
	for _, name := range opts.DisabledFiles {
		if name = strings.TrimSpace(name); name != "" {
			state.disabledSet[strings.ToLower(name)] = true
		}
	}

	for _, entry := range entries {
		name := entry.Name()
		if isHidden(name) {
			continue
		}
		path := filepath.Join(opts.Dir, name)
		// 符号链接一律不跟随：既能阻止目录穿越，也避免链接目标被替换后
		// 绕过文件权限与摘要校验。
		if entry.Type()&os.ModeSymlink != 0 {
			if IsLuaScript(name) {
				state.errs = append(state.errs, fmt.Sprintf("%s: 插件脚本不能是符号链接", name))
			} else if target, statErr := os.Stat(path); statErr == nil && target.IsDir() {
				state.errs = append(state.errs, fmt.Sprintf("%s: 插件目录不能是符号链接", name))
			}
			continue
		}
		if entry.IsDir() {
			state.scanPluginDir(name, path)
			continue
		}
		// 兼容布局：直接平铺的 Lua 文件。
		if !IsLuaScript(name) {
			continue
		}
		info, infoErr := entry.Info()
		if infoErr != nil {
			state.errs = append(state.errs, fmt.Sprintf("%s: %v", name, infoErr))
			continue
		}
		state.addCandidate(name, path, info)
	}

	return state.candidates, state.errs, state.disabledFiles
}

// scanPluginDir 扫描一个新布局插件目录，要求目录内恰好一个普通 Lua 文件。
func (s *scanState[M]) scanPluginDir(dirName, dirPath string) {
	entries, err := os.ReadDir(dirPath)
	if err != nil {
		s.errs = append(s.errs, fmt.Sprintf("读取插件目录 %s 失败: %v", dirName, err))
		return
	}
	type luaEntry struct {
		name string
		path string
		info os.FileInfo
	}
	var luaFiles []luaEntry
	var luaNames []string
	for _, entry := range entries {
		name := entry.Name()
		if isHidden(name) || !IsLuaScript(name) {
			continue
		}
		luaNames = append(luaNames, name)
		path := filepath.Join(dirPath, name)
		info, infoErr := entry.Info()
		if infoErr != nil {
			s.errs = append(s.errs, fmt.Sprintf("%s/%s: %v", dirName, name, infoErr))
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 {
			s.errs = append(s.errs, fmt.Sprintf("%s/%s: 插件脚本不能是符号链接", dirName, name))
			continue
		}
		if !info.Mode().IsRegular() {
			s.errs = append(s.errs, fmt.Sprintf("%s/%s: 不是普通文件", dirName, name))
			continue
		}
		luaFiles = append(luaFiles, luaEntry{name: name, path: path, info: info})
	}
	if len(luaNames) > 1 {
		sort.Strings(luaNames)
		s.errs = append(s.errs, fmt.Sprintf("%s: 插件目录中包含多个 Lua 脚本（%s），已跳过", dirName, strings.Join(luaNames, ", ")))
		return
	}
	if len(luaFiles) != 1 {
		return
	}
	item := luaFiles[0]
	s.addCandidate(item.name, item.path, item.info)
}

// addCandidate 对单个 Lua 文件执行启停、权限、摘要与 manifest 校验。
func (s *scanState[M]) addCandidate(name, path string, info os.FileInfo) {
	// 文件级停用设置与安装记录都按 Lua 文件名匹配，与所在目录无关。
	if s.disabledSet[strings.ToLower(name)] {
		s.disabledFiles = append(s.disabledFiles, name)
		return
	}
	if info == nil {
		var err error
		info, err = os.Lstat(path)
		if err != nil {
			s.errs = append(s.errs, fmt.Sprintf("%s: %v", name, err))
			return
		}
	}
	if !info.Mode().IsRegular() {
		s.errs = append(s.errs, fmt.Sprintf("%s: 不是普通文件", name))
		return
	}
	// Windows 的 os.Stat 不提供 POSIX 权限位，统一报告 0666；
	// 脚本是数据文件，不在该平台做组/其他用户可写检查。
	if runtime.GOOS != "windows" && info.Mode()&0o022 != 0 {
		s.errs = append(s.errs, fmt.Sprintf("%s: 插件文件允许组或其他用户写入，已拒绝加载", name))
		return
	}
	// 摘要必须在执行 manifest 前校验，避免先运行被替换文件的 manifest 逻辑。
	digest, err := discovery.FileSHA256(path)
	if err != nil {
		s.errs = append(s.errs, fmt.Sprintf("%s: %v", name, err))
		return
	}
	if expected := strings.TrimSpace(s.opts.ExpectedDigests[name]); expected != "" {
		if !strings.EqualFold(expected, digest) {
			s.errs = append(s.errs, fmt.Sprintf("%s: 文件摘要与安装记录不一致，已拒绝加载", name))
			return
		}
	}
	// manifest 只由脚本内容决定：摘要已校验通过后可以先查缓存，
	// 命中时跳过子进程探测；未命中再执行并写回。
	var manifest M
	if cached, found := s.opts.ManifestCache.Get(digest); found {
		manifest = cached
	} else {
		if s.opts.Inspect == nil {
			s.errs = append(s.errs, fmt.Sprintf("%s: 未配置脚本探测函数", name))
			return
		}
		manifest, err = s.opts.Inspect(path)
		if err != nil {
			s.errs = append(s.errs, fmt.Sprintf("%s: %v", name, err))
			return
		}
		s.opts.ManifestCache.Put(digest, manifest)
	}
	if declared := s.opts.DeclaredSHA256(manifest); declared != "" && !strings.EqualFold(declared, digest) {
		s.errs = append(s.errs, fmt.Sprintf("%s: sha256 校验失败", name))
		return
	}
	if err := s.opts.Validate(manifest); err != nil {
		s.errs = append(s.errs, fmt.Sprintf("%s: %v", name, err))
		return
	}
	s.candidates = append(s.candidates, Candidate[M]{Name: name, Path: path, Manifest: manifest, Digest: digest})
}

func isHidden(name string) bool {
	return strings.HasPrefix(name, ".")
}
