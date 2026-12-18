package detector

import (
	"regexp"
	"strings"
)

var apiKeyRe = regexp.MustCompile(strings.Join([]string{
	`ghs_[A-Za-z0-9]+_[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`,
	`gh[pousr]_[A-Za-z0-9_]{36,}`,
	`github_pat_[A-Za-z0-9_]{40,}`,
	`(?:glpat|gldt|glrt|glptt|gloas)-[A-Za-z0-9_-]{20,}(?:\.[A-Za-z0-9_-]+)*`,
	`npm_[A-Za-z0-9]{36}`,
	`pypi-AgEI[A-Za-z0-9_-]{46,}`,
	`(?:sk-|admin-|adm_sc_[a-fA-F0-9]{24}_|sk-or-v1-)[a-fA-F0-9]{64}`,
	`sk-(?:[A-Za-z0-9]{48}|[a-fA-F0-9]{32})`,
	`sk-(?:proj|svcacct|admin|ant-(?:api|oat|admin)[0-9]{2})-[A-Za-z0-9_-]{24,}`,
	`AIza[A-Za-z0-9_-]{35}`,
	`hf_[A-Za-z0-9]{30,}`,
	`(?:gsk_|xai-)[A-Za-z0-9]{40,}`,
	`(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,}`,
	`xox[bpa]-[0-9]+-[0-9]+-[A-Za-z0-9-]{16,}`,
}, "|"))

var sub2APIFieldRe = regexp.MustCompile(`(?i:sub2api[ \t_-]*(?:admin[ \t_-]*)?(?:api[ \t_-]*)?(?:key|token|密钥|密鑰|金鑰|令牌))["']?[ \t]*[:：=][ \t]*["'“「]?([A-Za-z0-9_-]{16,})`)

func scanAPIKeys(text, label string) []Span {
	if label == "" {
		return nil
	}
	var out []Span
	for _, match := range apiKeyRe.FindAllStringIndex(text, -1) {
		start, end := match[0], match[1]
		if tokenBounded(text, start, end) {
			out = append(out, Span{start, end, label, 0.999})
		}
	}
	for _, match := range sub2APIFieldRe.FindAllStringSubmatchIndex(text, -1) {
		if tokenBounded(text, match[0], match[1]) {
			out = append(out, Span{match[2], match[3], label, 0.98})
		}
	}
	return out
}

func tokenBounded(text string, start, end int) bool {
	return (start == 0 || !isTokenByte(text[start-1])) && (end == len(text) || !isTokenByte(text[end]))
}
