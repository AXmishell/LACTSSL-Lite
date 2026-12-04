package service

import (
	"testing"

	"lactssl/internal/model"
)

func TestZotrusDNSRecordType(t *testing.T) {
	tests := []struct {
		name      string
		tokenType string
		tokenPath string
		want      string
		wantErr   bool
	}{
		{
			name:      "tokenPath 默认使用 CNAME",
			tokenPath: "_token.example.com",
			want:      "CNAME",
		},
		{
			name:      "零信返回 TXT 但带 tokenPath 时仍使用 CNAME",
			tokenType: "TXT",
			tokenPath: "_token.example.com",
			want:      "CNAME",
		},
		{
			name:      "显式 CNAME",
			tokenType: "CNAME",
			tokenPath: "_token.example.com",
			want:      "CNAME",
		},
		{
			name:      "显式 CNAME 且无 tokenPath",
			tokenType: "CNAME",
			want:      "CNAME",
		},
		{
			name:    "无 tokenPath 且无 CNAME 目标",
			wantErr: true,
		},
		{
			name:      "显式 TXT 且无 tokenPath",
			tokenType: "TXT",
			wantErr:   true,
		},
		{
			name:      "不支持的类型",
			tokenType: "A",
			tokenPath: "_token.example.com",
			wantErr:   true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := zotrusDNSRecordType(test.tokenType, test.tokenPath)
			if test.wantErr {
				if err == nil {
					t.Fatalf("zotrusDNSRecordType(%q, %q) 未返回错误", test.tokenType, test.tokenPath)
				}
				return
			}
			if err != nil {
				t.Fatalf("zotrusDNSRecordType(%q, %q) error = %v", test.tokenType, test.tokenPath, err)
			}
			if got != test.want {
				t.Fatalf("zotrusDNSRecordType(%q, %q) = %q, want %q", test.tokenType, test.tokenPath, got, test.want)
			}
		})
	}
}

func TestZotrusChallengeRecord(t *testing.T) {
	tests := []struct {
		name      string
		domain    string
		tokenPath string
		tokenType string
		token     string
		wantName  string
		wantType  string
		wantValue string
		wantErr   bool
	}{
		{
			name:      "tokenPath 指定 CNAME",
			domain:    "example.com",
			tokenPath: "_acme-challenge.example.com",
			tokenType: "TXT",
			token:     "target.example.net",
			wantName:  "_acme-challenge.example.com",
			wantType:  "CNAME",
			wantValue: "target.example.net",
		},
		{
			name:      "显式 CNAME 使用 token 作为目标",
			domain:    "example.com",
			tokenType: "CNAME",
			token:     "target.example.net",
			wantName:  "_acme-challenge.example.com",
			wantType:  "CNAME",
			wantValue: "target.example.net",
		},
		{
			name:      "无 tokenPath 且无 CNAME 目标",
			domain:    "example.com",
			tokenType: "TXT",
			token:     "dns-01-value",
			wantErr:   true,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			name, recordType, value, err := zotrusChallengeRecord(test.domain, test.tokenPath, test.tokenType, test.token)
			if test.wantErr {
				if err == nil {
					t.Fatal("zotrusChallengeRecord 未返回错误")
				}
				return
			}
			if err != nil {
				t.Fatalf("zotrusChallengeRecord error = %v", err)
			}
			if name != test.wantName || recordType != test.wantType || value != test.wantValue {
				t.Fatalf("zotrusChallengeRecord = (%q, %q, %q), want (%q, %q, %q)", name, recordType, value, test.wantName, test.wantType, test.wantValue)
			}
		})
	}
}

func TestMergeZotrusChallengeFields(t *testing.T) {
	tests := []struct {
		name           string
		authzToken     string
		authzPath      string
		authzType      string
		challengeToken string
		challengePath  string
		challengeType  string
		wantToken      string
		wantPath       string
		wantType       string
	}{
		{
			name:           "authorization 非空值优先",
			authzToken:     "authz-token",
			authzPath:      "_authz.example.com",
			authzType:      "CNAME",
			challengeToken: "challenge-token",
			challengePath:  "_challenge.example.com",
			challengeType:  "TXT",
			wantToken:      "authz-token",
			wantPath:       "_authz.example.com",
			wantType:       "CNAME",
		},
		{
			name:           "challenge 资源补充缺失字段",
			challengeToken: "challenge-token",
			challengePath:  "_challenge.example.com",
			challengeType:  "CNAME",
			wantToken:      "challenge-token",
			wantPath:       "_challenge.example.com",
			wantType:       "CNAME",
		},
		{
			name:           "同一 token 不同来源",
			authzToken:     "same-token",
			challengeToken: "same-token",
			challengePath:  "_challenge.example.com",
			wantToken:      "same-token",
			wantPath:       "_challenge.example.com",
		},
		{
			name:          "部分字段缺失时逐项补充",
			authzToken:    "authz-token",
			challengePath: "_challenge.example.com",
			challengeType: "CNAME",
			wantToken:     "authz-token",
			wantPath:      "_challenge.example.com",
			wantType:      "CNAME",
		},
		{
			name: "全部为空",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			token, tokenPath, tokenType := mergeZotrusChallengeFields(test.authzToken, test.authzPath, test.authzType, test.challengeToken, test.challengePath, test.challengeType)
			if token != test.wantToken || tokenPath != test.wantPath || tokenType != test.wantType {
				t.Fatalf("mergeZotrusChallengeFields = (%q, %q, %q), want (%q, %q, %q)", token, tokenPath, tokenType, test.wantToken, test.wantPath, test.wantType)
			}
		})
	}
}

func TestNormalizeZotrusChallengeRecordTypes(t *testing.T) {
	challenges := []model.ZotrusChallenge{
		{TokenPath: "_token.example.com", RecordType: "TXT"},
		{TokenPath: "_valid.example.com", RecordType: "CNAME"},
	}
	changed, err := normalizeZotrusChallengeRecordTypes(challenges)
	if err != nil {
		t.Fatalf("normalizeZotrusChallengeRecordTypes error = %v", err)
	}
	if !changed {
		t.Fatal("期望历史 TXT 记录被修正为 CNAME")
	}
	if challenges[0].RecordType != "CNAME" {
		t.Fatalf("带 tokenPath 的 TXT 记录类型 = %q, want CNAME", challenges[0].RecordType)
	}
	if challenges[1].RecordType != "CNAME" {
		t.Fatalf("已存在的 CNAME 记录类型 = %q, want CNAME", challenges[1].RecordType)
	}
}

func TestNormalizeZotrusChallengeRecordTypesRejectsLegacyTXT(t *testing.T) {
	challenges := []model.ZotrusChallenge{
		{RecordName: "_acme-challenge.example.com", Token: "dns-01-txt-value", RecordType: "TXT"},
	}
	if _, err := normalizeZotrusChallengeRecordTypes(challenges); err == nil {
		t.Fatal("无 tokenPath 的历史 TXT 记录应返回 cname_required 错误")
	}
}

func TestValidateZotrusCNAMEChallenge(t *testing.T) {
	tests := []struct {
		name      string
		challenge model.ZotrusChallenge
		wantErr   bool
	}{
		{
			name:      "tokenPath 非空",
			challenge: model.ZotrusChallenge{TokenPath: "_token.example.com", Token: "target.example.net"},
		},
		{
			name:      "显式 CNAME 且 token 为主机名",
			challenge: model.ZotrusChallenge{TokenType: "CNAME", Token: "target.example.net"},
		},
		{
			name:      "显式 CNAME 但 token 不是主机名",
			challenge: model.ZotrusChallenge{TokenType: "CNAME", Token: "dns-01-value"},
			wantErr:   true,
		},
		{
			name:      "无 tokenPath 且无 CNAME 目标",
			challenge: model.ZotrusChallenge{Token: "dns-01-value"},
			wantErr:   true,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := validateZotrusCNAMEChallenge(test.challenge)
			if test.wantErr && err == nil {
				t.Fatal("validateZotrusCNAMEChallenge 未返回错误")
			}
			if !test.wantErr && err != nil {
				t.Fatalf("validateZotrusCNAMEChallenge error = %v", err)
			}
		})
	}
}
