package luaplugin

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"
)

// dnsManifestRecordWriteExcluded 列出无法用任意记录名写入的服务商：
// 它们只维护固定记录（DDNS、acme-dns、记录 ID 映射等），不声明
// record-write-v1，宿主应回退到手动 DNS 流程。
var dnsManifestRecordWriteExcluded = map[string]bool{
	"acmedns.lua":      true,
	"selfhostde.lua":   true,
	"selfhostdev2.lua": true,
	"mydnsjp.lua":      true,
	"dnshomede.lua":    true,
	"duckdns.lua":      true,
	"stackpath.lua":    true,
}

// TestOfficialDNSManifests 检查官方 DNS 脚本仍可解析，并确保支持任意记录
// 写入的服务商声明了 record-write-v1，避免宿主把任意记录交给固定记录型服务商。
func TestOfficialDNSManifests(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", "..", "..", "..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join(root, "plugins", "main", "scripts", "dns", "*.lua"))
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatal("未找到官方 DNS 脚本")
	}
	included, excluded := 0, 0
	for _, file := range files {
		name := filepath.Base(file)
		out, err := Manifest(context.Background(), file, Config{Timeout: 5 * time.Second})
		if err != nil {
			t.Errorf("%s: manifest 失败: %v", name, err)
			continue
		}
		var manifest struct {
			Providers []struct {
				ID           string   `json:"id"`
				Capabilities []string `json:"capabilities"`
			} `json:"providers"`
		}
		if err := json.Unmarshal(out, &manifest); err != nil {
			t.Errorf("%s: manifest JSON 非法: %v", name, err)
			continue
		}
		if len(manifest.Providers) != 1 {
			t.Errorf("%s: providers = %d, want 1", name, len(manifest.Providers))
			continue
		}
		seen := map[string]bool{}
		for _, capability := range manifest.Providers[0].Capabilities {
			if seen[capability] {
				t.Errorf("%s: 能力位重复 %q", name, capability)
			}
			seen[capability] = true
		}
		has := seen["record-write-v1"]
		if dnsManifestRecordWriteExcluded[name] {
			excluded++
			if has {
				t.Errorf("%s: 固定记录型服务商不应声明 record-write-v1", name)
			}
			continue
		}
		included++
		if !has {
			t.Errorf("%s: 缺少 record-write-v1", name)
		}
	}
	t.Logf("checked %d DNS scripts (%d included, %d excluded)", len(files), included, excluded)
}
