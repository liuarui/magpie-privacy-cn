package detector

import (
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Labels are the names Magpie's third-party privacy-model protocol accepts.
// account_number and private_phone survive Magpie's own post-filters; a
// Unicode email is reported as private_address because Magpie currently
// drops a private_email span whose first byte is not ASCII.
const (
	LabelAccount = "account_number"
	LabelAddress = "private_address"
	LabelPhone   = "private_phone"
)

// Span is one sensitive value. Offsets are UTF-8 byte offsets into the
// text that was scanned.
type Span struct {
	Start int
	End   int
	Label string
	Score float64
}

// Detector finds structured Chinese identifiers. It is deterministic and
// keeps no state.
type Detector struct{}

func New() *Detector { return &Detector{} }

var (
	usccRe     = regexp.MustCompile(`[0-9A-HJ-NPQRTUWXY]{18}`)
	id18Re     = regexp.MustCompile(`[1-9][0-9]{5}[0-9]{11}[0-9Xx]`)
	id15Re     = regexp.MustCompile(`[1-9][0-9]{14}`)
	plateRe    = regexp.MustCompile(`(?:京|津|沪|渝|冀|豫|云|辽|黑|湘|皖|鲁|新|苏|浙|赣|鄂|桂|甘|晋|蒙|陕|吉|闽|贵|粤|青|藏|川|宁|琼)[A-HJ-NP-Z][A-HJ-NP-Z0-9]{4,6}[挂学警港澳]?`)
	landlineRe = regexp.MustCompile(`(?:\+?86[ -]?|0086[ -]?)?(?:\((?:0(?:10|2[0-9]|[3-9][0-9]{2}))\)|0(?:10|2[0-9]|[3-9][0-9]{2}))[ -]?[2-9][0-9]{6,7}`)
)

var (
	usccWeights = [...]int{1, 3, 9, 27, 19, 26, 16, 17, 20, 29, 25, 13, 8, 24, 10, 30, 28}
	idWeights   = [...]int{7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2}
	provinces   = map[string]bool{
		"11": true, "12": true, "13": true, "14": true, "15": true,
		"21": true, "22": true, "23": true,
		"31": true, "32": true, "33": true, "34": true, "35": true, "36": true, "37": true,
		"41": true, "42": true, "43": true, "44": true, "45": true, "46": true,
		"50": true, "51": true, "52": true, "53": true, "54": true,
		"61": true, "62": true, "63": true, "64": true, "65": true,
		"71": true, "81": true, "82": true,
	}
)

// Scan returns non-overlapping spans in text.
func (d *Detector) Scan(text string) []Span {
	if text == "" {
		return nil
	}
	var found []Span
	found = append(found, scanUSCC(text)...)
	found = append(found, scanIDCards(text, time.Now().UTC())...)
	found = append(found, scanLandlines(text)...)
	found = append(found, scanUnicodeEmails(text)...)
	found = append(found, scanPlates(text)...)
	return choose(found)
}

// ScanBatch scans texts in protocol order.
func (d *Detector) ScanBatch(texts []string) [][]Span {
	out := make([][]Span, len(texts))
	for i, text := range texts {
		out[i] = d.Scan(text)
	}
	return out
}

func scanUSCC(text string) []Span {
	var out []Span
	for _, loc := range usccRe.FindAllStringIndex(text, -1) {
		if !asciiBounded(text, loc[0], loc[1]) || !validUSCC(text[loc[0]:loc[1]]) {
			continue
		}
		out = append(out, Span{loc[0], loc[1], LabelAccount, 0.995})
	}
	return out
}

func scanIDCards(text string, now time.Time) []Span {
	var out []Span
	for _, loc := range id18Re.FindAllStringIndex(text, -1) {
		if !asciiBounded(text, loc[0], loc[1]) || !validID18(text[loc[0]:loc[1]], now) {
			continue
		}
		out = append(out, Span{loc[0], loc[1], LabelAccount, 0.995})
	}
	for _, loc := range id15Re.FindAllStringIndex(text, -1) {
		if loc[0] > 0 && isASCIIDigit(text[loc[0]-1]) || loc[1] < len(text) && isASCIIDigit(text[loc[1]]) {
			continue
		}
		if !asciiBounded(text, loc[0], loc[1]) || !validID15(text[loc[0]:loc[1]], now) {
			continue
		}
		out = append(out, Span{loc[0], loc[1], LabelAccount, 0.985})
	}
	return out
}

func scanPlates(text string) []Span {
	var out []Span
	for _, loc := range plateRe.FindAllStringIndex(text, -1) {
		if !asciiBounded(text, loc[0], loc[1]) || !validPlate(text[loc[0]:loc[1]]) {
			continue
		}
		out = append(out, Span{loc[0], loc[1], LabelAccount, 0.97})
	}
	return out
}

func scanLandlines(text string) []Span {
	var out []Span
	for _, loc := range landlineRe.FindAllStringIndex(text, -1) {
		if !asciiBounded(text, loc[0], loc[1]) || !validLandline(text[loc[0]:loc[1]]) {
			continue
		}
		out = append(out, Span{loc[0], loc[1], LabelPhone, 0.94})
	}
	return out
}

// scanUnicodeEmails handles the gap Magpie's ASCII email rule leaves. It
// only emits an email whose local part has a non-ASCII rune; ASCII mail is
// already handled by Magpie's own rules.
func scanUnicodeEmails(text string) []Span {
	var out []Span
	for at := 0; at < len(text); at++ {
		if text[at] != '@' {
			continue
		}
		start := at
		for start > 0 {
			r, size := utf8.DecodeLastRuneInString(text[:start])
			if !emailLocalRune(r) {
				break
			}
			start -= size
		}
		end := at + 1
		for end < len(text) {
			r, size := utf8.DecodeRuneInString(text[end:])
			if !emailDomainRune(r) {
				break
			}
			end += size
		}
		if start == at || end == at+1 {
			continue
		}
		value := text[start:end]
		if !strings.ContainsFunc(value[:at-start], func(r rune) bool { return r > unicode.MaxASCII }) {
			continue
		}
		if !asciiBounded(text, start, end) || !validEmail(value) {
			continue
		}
		out = append(out, Span{start, end, LabelAddress, 0.88})
	}
	return out
}

func choose(in []Span) []Span {
	if len(in) == 0 {
		return nil
	}
	sort.SliceStable(in, func(i, j int) bool {
		if in[i].Start != in[j].Start {
			return in[i].Start < in[j].Start
		}
		if in[i].Score != in[j].Score {
			return in[i].Score > in[j].Score
		}
		return in[i].End > in[j].End
	})
	out := in[:0]
	lastEnd := -1
	for _, span := range in {
		if span.Start < lastEnd {
			continue
		}
		out = append(out, span)
		lastEnd = span.End
	}
	return out
}

func validUSCC(value string) bool {
	if len(value) != 18 {
		return false
	}
	const alphabet = "0123456789ABCDEFGHJKLMNPQRTUWXY"
	sum := 0
	for i := 0; i < 17; i++ {
		n := strings.IndexByte(alphabet, value[i])
		if n < 0 {
			return false
		}
		sum += usccWeights[i] * n
	}
	return value[17] == alphabet[(31-sum%31)%31]
}

func validID18(value string, now time.Time) bool {
	if len(value) != 18 || !provinces[value[:2]] || !validBirth(value[6:14], 1880, now.Year()) {
		return false
	}
	sum := 0
	for i := 0; i < 17; i++ {
		if value[i] < '0' || value[i] > '9' {
			return false
		}
		sum += int(value[i]-'0') * idWeights[i]
	}
	const check = "10X98765432"
	return byte(strings.ToUpper(value[17:])[0]) == check[sum%11]
}

func validID15(value string, now time.Time) bool {
	if len(value) != 15 || !provinces[value[:2]] {
		return false
	}
	for i := range value {
		if value[i] < '0' || value[i] > '9' {
			return false
		}
	}
	return validBirth("19"+value[6:12], 1900, now.Year())
}

func validBirth(ymd string, minYear, maxYear int) bool {
	if len(ymd) != 8 {
		return false
	}
	year := number(ymd[:4])
	month := number(ymd[4:6])
	day := number(ymd[6:8])
	if year < minYear || year > maxYear || month < 1 || month > 12 || day < 1 {
		return false
	}
	return day <= time.Date(year, time.Month(month)+1, 0, 0, 0, 0, 0, time.UTC).Day()
}

func validPlate(value string) bool {
	runes := []rune(value)
	if len(runes) < 7 || len(runes) > 9 {
		return false
	}
	rest := runes[2:]
	if last := rest[len(rest)-1]; strings.ContainsRune("挂学警港澳", last) {
		rest = rest[:len(rest)-1]
		if len(rest) != 4 && len(rest) != 5 {
			return false
		}
	} else if len(rest) != 5 && len(rest) != 6 {
		return false
	}
	hasDigit := false
	for _, r := range rest {
		switch {
		case r >= '0' && r <= '9':
			hasDigit = true
		case r >= 'A' && r <= 'Z' && r != 'I' && r != 'O':
		default:
			return false
		}
	}
	return hasDigit
}

func validLandline(value string) bool {
	var digits strings.Builder
	for i := 0; i < len(value); i++ {
		if value[i] >= '0' && value[i] <= '9' {
			digits.WriteByte(value[i])
		}
	}
	s := digits.String()
	if strings.HasPrefix(s, "0086") {
		s = s[4:]
	} else if strings.HasPrefix(s, "86") && len(s) > 10 {
		s = s[2:]
	}
	if len(s) != 10 && len(s) != 11 && len(s) != 12 {
		return false
	}
	if s[0] != '0' || s[1] == '1' && s[2] != '0' {
		return false
	}
	area := 3
	if len(s) >= 4 && s[1] >= '3' && s[1] <= '9' {
		area = 4
	}
	local := s[area:]
	return len(local) >= 7 && len(local) <= 8 && local[0] >= '2' && local[0] <= '9'
}

func validEmail(value string) bool {
	at := strings.LastIndexByte(value, '@')
	if at <= 0 || at == len(value)-1 || strings.Count(value, "@") != 1 {
		return false
	}
	local, domain := value[:at], value[at+1:]
	if utf8.RuneCountInString(local) > 64 || local[0] == '.' || local[len(local)-1] == '.' ||
		strings.Contains(local, "..") || strings.Contains(domain, "..") {
		return false
	}
	labels := strings.Split(domain, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if label == "" || len([]rune(label)) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, r := range label {
			if !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '-' {
				return false
			}
		}
	}
	tld := []rune(labels[len(labels)-1])
	return len(tld) >= 2 && unicode.IsLetter(tld[0]) && unicode.IsLetter(tld[len(tld)-1])
}

func emailLocalRune(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune("._%+-", r)
}

func emailDomainRune(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '.' || r == '-'
}

func asciiBounded(text string, start, end int) bool {
	return (start == 0 || !isASCIIWord(text[start-1])) && (end == len(text) || !isASCIIWord(text[end]))
}

func isASCIIWord(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_'
}

func isASCIIDigit(c byte) bool { return c >= '0' && c <= '9' }

func number(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		n = n*10 + int(s[i]-'0')
	}
	return n
}
