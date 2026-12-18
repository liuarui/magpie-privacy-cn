package detector

import (
	"strings"
	"testing"
)

func TestAPIKeyFormats(t *testing.T) {
	body := strings.Repeat("Q7bC", 9)
	hex := strings.Repeat("1a2b3c4d", 8)
	keys := []string{
		"ghp_" + body, "gho_" + body, "ghu_" + body, "ghs_" + body, "ghr_" + body + body,
		"github_pat_" + body[:22] + "_" + body + body[:23],
		"ghs_123456_" + body + "." + body + "-_" + body + "." + body,
		"sk-" + hex, "admin-" + hex, "adm_sc_" + hex[:24] + "_" + hex,
		"glpat-" + body[:20], "glpat-" + body + ".01." + body[:8],
		"npm_" + body, "pypi-AgEI" + body + body,
		"sk-" + hex[:32], "sk-" + body + body[:12], "sk-or-v1-" + hex,
		"sk-proj-" + body + "_-" + body, "sk-svcacct-" + body, "sk-admin-" + body,
		"sk-ant-api03-" + body + "-" + body, "sk-ant-oat01-" + body,
		"AIza" + body[:35], "hf_" + body[:34], "gsk_" + body + body,
		"xai-" + body + body, "sk_live_" + body, "rk_test_" + body,
		"xoxb-" + strings.Repeat("12", 5) + "-" + strings.Repeat("34", 5) + "-" + body,
	}
	rules := NewWith(RuleLabels())
	legacy := New()
	for _, key := range keys {
		requireSingleSpan(t, rules, "密钥“"+key+"”。", key, "API_KEY")
		requireSingleSpan(t, legacy, "Authorization: Bearer "+key+"\n", key, LabelSecret)
	}
}

func TestSub2APIKeyFields(t *testing.T) {
	rules := NewWith(RuleLabels())
	custom := strings.Repeat("Qt_2-b7A", 2)
	for _, prefix := range []string{
		"SUB2API_API_KEY=", "sub2apiKey: ", "Sub2API 密钥：", "Sub2API Admin API Key = ",
		`{"sub2api_token": `, "sub2api-api-key=",
	} {
		requireSingleSpan(t, rules, prefix+`"`+custom+`"`, custom, "API_KEY")
	}
	key := "sk-" + strings.Repeat("1a2b3c4d", 8)
	requireSingleSpan(t, rules, "SUB2API_API_KEY="+key, key, "API_KEY")
}

func TestAPIKeyBoundaries(t *testing.T) {
	rules := NewWith(RuleLabels())
	hex := strings.Repeat("1a2b3c4d", 8)
	body := strings.Repeat("Qu5b", 9)
	for _, input := range []string{
		hex, "commit " + hex[:40], "sk-how-to-configure-a-local-model-in-magpie",
		"ghp_" + body[:35], "github_pat_example", "prefix_ghp_" + body,
		"npm_" + body + "x", "pk_live_" + body, "user-sk-" + hex,
		"sk-" + hex + "z", "sk-" + hex[:63], "sk-" + hex[:32] + "-suffix",
		"admin-" + hex[:32], "adm_sc_" + hex[:24], "custom_" + body,
		"SUB2API_API_KEY=short", "SUB2API_KEY=" + body[:15],
		"SUB2API_KEY=\n" + body, "SUB2API_KEY=$" + "{SUB2API_API_KEY}",
		"EXAMPLE_SUB2API_KEY=" + body, "SUB2API_BASE_URL=https://example.org",
	} {
		if got := rules.Scan(input); len(got) != 0 {
			t.Errorf("unexpected match for %q: %+v", input, got)
		}
	}
	first, second := "ghp_"+body, "sk-"+hex
	text := "中文 https://" + first + "@github.com/repo?key=" + second + "&n=1"
	spans := rules.Scan(text)
	if len(spans) != 2 || text[spans[0].Start:spans[0].End] != first || text[spans[1].Start:spans[1].End] != second {
		t.Fatalf("wrong key offsets: %+v", spans)
	}
}
