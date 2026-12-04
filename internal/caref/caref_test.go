package caref

import "testing"

func TestLoadLetsEncryptProfile(t *testing.T) {
	p := For("letsencrypt")
	if p.Status != "published" {
		t.Fatalf("letsencrypt status = %q, want published", p.Status)
	}
	if p.SourceURL == "" {
		t.Fatal("letsencrypt source_url is empty")
	}
	if len(p.Items) == 0 {
		t.Fatal("letsencrypt items is empty")
	}
}

func TestGoogleProfile(t *testing.T) {
	p := For("google")
	if p.Status != "partial" {
		t.Fatalf("google status = %q, want partial", p.Status)
	}
	if p.NoteKey == "" {
		t.Fatal("google note_key is empty")
	}
	if len(p.Items) == 0 {
		t.Fatal("google items is empty")
	}
}

func TestUnknownProfile(t *testing.T) {
	p := For("does-not-exist")
	if p.Status != "unpublished" {
		t.Fatalf("unknown status = %q, want unpublished", p.Status)
	}
	if p.Items == nil {
		t.Fatal("unknown items is nil, want empty slice")
	}
	if len(p.Items) != 0 {
		t.Fatalf("unknown items length = %d, want 0", len(p.Items))
	}
	if Has("does-not-exist") {
		t.Fatal("Has reported unknown profile as present")
	}
}

func TestAllReturnsDeepCopy(t *testing.T) {
	all := All()
	profile, ok := all["letsencrypt"]
	if !ok || len(profile.Items) == 0 {
		t.Fatal("All 未返回 letsencrypt 参考值")
	}
	profile.Items[0].Scope = "tampered"
	next := All()["letsencrypt"]
	if next.Items[0].Scope == "tampered" {
		t.Fatal("All 返回值修改影响了内部数据")
	}
}

func TestForReturnsDeepCopy(t *testing.T) {
	original := For("letsencrypt")
	if len(original.Items) == 0 {
		t.Fatal("letsencrypt items is empty")
	}
	wantScope := original.Items[0].Scope

	modified := For("letsencrypt")
	modified.Items[0].Scope = "tampered"
	modified.Items = append(modified.Items, Item{Scope: "extra"})
	modified.Status = "tampered"

	next := For("letsencrypt")
	if next.Items[0].Scope != wantScope {
		t.Fatalf("cached item scope = %q, want %q", next.Items[0].Scope, wantScope)
	}
	if len(next.Items) != len(original.Items) {
		t.Fatalf("cached items length = %d, want %d", len(next.Items), len(original.Items))
	}
	if next.Status != "published" {
		t.Fatalf("cached status = %q, want published", next.Status)
	}
}

func TestAllProfilesValid(t *testing.T) {
	if len(profiles) == 0 {
		t.Fatal("no profiles loaded")
	}
	for value, p := range profiles {
		switch p.Status {
		case "published", "partial":
			if p.SourceURL == "" {
				t.Errorf("%s: source_url is empty for status %q", value, p.Status)
			}
			if len(p.Items) == 0 {
				t.Errorf("%s: items is empty for status %q", value, p.Status)
			}
		case "unpublished":
			// 未公开的 CA 不允许携带来源与条目。
			if p.SourceURL != "" {
				t.Errorf("%s: unpublished profile has source_url", value)
			}
			if len(p.Items) != 0 {
				t.Errorf("%s: unpublished profile has %d items", value, len(p.Items))
			}
		default:
			t.Errorf("%s: invalid status %q", value, p.Status)
		}
		for i, item := range p.Items {
			if item.Scope == "" {
				t.Errorf("%s[%d]: scope is empty", value, i)
			}
			if item.Metric == "" {
				t.Errorf("%s[%d]: metric is empty", value, i)
			}
			if item.Limit <= 0 {
				t.Errorf("%s[%d]: limit = %d, want > 0", value, i, item.Limit)
			}
			if item.WindowSeconds < 0 {
				t.Errorf("%s[%d]: window_seconds = %d, want >= 0", value, i, item.WindowSeconds)
			}
		}
	}
}
