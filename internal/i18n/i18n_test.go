package i18n

import (
	"testing"

	sdk "lactssl/pluginsdk/i18n"
)

func TestParseAcceptLanguageSimplifiedChinese(t *testing.T) {
	// 简体标签必须稳定归到 zh-CN，不能因为 map 遍历顺序落到 zh-TW。
	cases := []string{
		"zh",
		"zh-Hans",
		"zh-hans",
		"zh-Hans-CN",
		"zh_CN.UTF-8",
		"zh_CN.utf8",
		"zh-CN",
	}
	for _, tag := range cases {
		if got := ParseAcceptLanguage(tag); got != ZhCN {
			t.Errorf("ParseAcceptLanguage(%q) = %q, want %q", tag, got, ZhCN)
		}
	}
}

func TestParseAcceptLanguageTraditionalChinese(t *testing.T) {
	// 繁体标签保持归到 zh-TW。
	cases := []string{"zh-TW", "zh-Hant", "zh-Hant-HK", "zh_HK", "zh-MO"}
	for _, tag := range cases {
		if got := ParseAcceptLanguage(tag); got != ZhTW {
			t.Errorf("ParseAcceptLanguage(%q) = %q, want %q", tag, got, ZhTW)
		}
	}
}

func TestParseAcceptLanguageCommonTags(t *testing.T) {
	cases := map[string]Locale{
		"en-US":                EnUS,
		"en-GB":                EnUS,
		"en_US.UTF-8@modifier": EnUS,
		"ja-JP":                JaJP,
		"ru-RU":                RuRU,
		"sr-Latn-RS":           Default,
		"*":                    Default,
		"":                     Default,
	}
	for tag, want := range cases {
		if got := ParseAcceptLanguage(tag); got != want {
			t.Errorf("ParseAcceptLanguage(%q) = %q, want %q", tag, got, want)
		}
	}
}

func TestParseAcceptLanguageDeterministic(t *testing.T) {
	// 同一输入循环多次必须得到相同结果，防止语言在请求间漂移。
	inputs := []string{"zh", "zh_CN.UTF-8", "zh-Hans", "zh-TW", "zh_HK", "en-US", "ja-JP"}
	for _, input := range inputs {
		want := ParseAcceptLanguage(input)
		for i := 0; i < 200; i++ {
			if got := ParseAcceptLanguage(input); got != want {
				t.Fatalf("ParseAcceptLanguage(%q) 第 %d 次 = %q, 首次 = %q", input, i, got, want)
			}
		}
	}
}

func TestRenderFallsBackToSDK(t *testing.T) {
	// meta.field.access_key.label 只存在于 SDK 语言包，宿主目录没有，
	// 因此非空且不等于 key 的渲染结果证明走了 SDK 回退。
	const key = "meta.field.access_key.label"
	rendered := Render(EnUS, Encode(key, nil))
	if rendered == "" {
		t.Fatal("Render(EnUS, SDK-only key) = empty, want translated text")
	}
	if rendered == key {
		t.Fatalf("Render(EnUS, SDK-only key) = %q, want translated text", rendered)
	}
}

func TestErrorTextRendersSDKError(t *testing.T) {
	// SDK 的 *Error 通过 LocalizedMessage 被宿主识别，可按请求语言渲染。
	if got := ErrorText(EnUS, sdk.E("service.url_blocked", "url", "http://example.invalid")); got == "" || got == "service.url_blocked" {
		t.Fatalf("ErrorText(EnUS, sdk error) = %q, want translated text", got)
	}
	// SDK-only key 通过 translate 的 SDK 回退渲染。
	if got := ErrorText(EnUS, sdk.E("meta.field.access_key.label")); got != "AccessKey" {
		t.Fatalf("ErrorText(EnUS, sdk-only key) = %q, want AccessKey", got)
	}
}

func TestRenderInternalKeyStillWorks(t *testing.T) {
	const key = "service.url_blocked"
	params := map[string]any{"url": "http://example.invalid"}
	want := T(EnUS, key, params)
	if want == "" || want == key {
		t.Fatalf("T(EnUS, %q) = %q, want translated text", key, want)
	}
	if got := Render(EnUS, Encode(key, params)); got != want {
		t.Fatalf("Render(EnUS, internal key) = %q, want %q", got, want)
	}
}
