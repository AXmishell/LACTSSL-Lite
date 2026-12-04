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
	"strings"

	"lactssl/internal/plugin/internal/runtime/discovery"
)

// Candidate 是通过全部文件检查与 manifest 校验的 Lua 插件脚本。
type Candidate[M any] struct {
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

// Scan 扫描插件目录并返回候选脚本、错误列表和被停用的文件名。
//
// 只接受扩展名为 .lua 的普通文件；其它文件（可执行文件、文本、签名等）
// 一律直接忽略。扫描顺序与失败处理保持稳定：先完整探测，调用方再替换
// 注册表，避免中途失败留下半套插件。符号链接、目录以及组/其他用户可写的
// 文件一律拒绝加载；仓库安装记录中的摘要先于 manifest 执行校验。
func Scan[M any](opts ScanOptions[M]) ([]Candidate[M], []string, []string) {
	var errs []string
	var disabledFiles []string
	entries, err := os.ReadDir(opts.Dir)
	if err != nil {
		if !os.IsNotExist(err) {
			errs = append(errs, fmt.Sprintf("读取%s失败: %v", opts.DirLabel, err))
		}
		return nil, errs, disabledFiles
	}

	disabledSet := make(map[string]bool, len(opts.DisabledFiles))
	for _, name := range opts.DisabledFiles {
		if name = strings.TrimSpace(name); name != "" {
			disabledSet[strings.ToLower(name)] = true
		}
	}

	var candidates []Candidate[M]
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		// 插件只支持 Lua 脚本，其它文件不参与扫描。
		if !IsLuaScript(name) {
			continue
		}
		if disabledSet[strings.ToLower(name)] {
			disabledFiles = append(disabledFiles, name)
			continue
		}
		path := filepath.Join(opts.Dir, name)
		// Lstat 拒绝符号链接；组或其他用户可写的文件一律不加载。
		info, err := os.Lstat(path)
		if err != nil || info.IsDir() {
			continue
		}
		if !info.Mode().IsRegular() {
			errs = append(errs, fmt.Sprintf("%s: 不是普通文件", name))
			continue
		}
		// Windows 的 os.Stat 不提供 POSIX 权限位，统一报告 0666；
		// 脚本是数据文件，不在该平台做组/其他用户可写检查。
		if runtime.GOOS != "windows" && info.Mode()&0o022 != 0 {
			errs = append(errs, fmt.Sprintf("%s: 插件文件允许组或其他用户写入，已拒绝加载", name))
			continue
		}
		// 摘要必须在执行 manifest 前校验，避免先运行被替换文件的 manifest 逻辑。
		digest, err := discovery.FileSHA256(path)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", name, err))
			continue
		}
		if expected := strings.TrimSpace(opts.ExpectedDigests[name]); expected != "" {
			if !strings.EqualFold(expected, digest) {
				errs = append(errs, fmt.Sprintf("%s: 文件摘要与安装记录不一致，已拒绝加载", name))
				continue
			}
		}
		// manifest 只由脚本内容决定：摘要已校验通过后可以先查缓存，
		// 命中时跳过子进程探测；未命中再执行并写回。
		var manifest M
		if cached, found := opts.ManifestCache.Get(digest); found {
			manifest = cached
		} else {
			if opts.Inspect == nil {
				errs = append(errs, fmt.Sprintf("%s: 未配置脚本探测函数", name))
				continue
			}
			manifest, err = opts.Inspect(path)
			if err != nil {
				errs = append(errs, fmt.Sprintf("%s: %v", name, err))
				continue
			}
			opts.ManifestCache.Put(digest, manifest)
		}
		if declared := opts.DeclaredSHA256(manifest); declared != "" && !strings.EqualFold(declared, digest) {
			errs = append(errs, fmt.Sprintf("%s: sha256 校验失败", name))
			continue
		}
		if err := opts.Validate(manifest); err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", name, err))
			continue
		}
		candidates = append(candidates, Candidate[M]{Path: path, Manifest: manifest, Digest: digest})
	}
	return candidates, errs, disabledFiles
}
