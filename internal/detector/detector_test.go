package detector

import (
	"strings"
	"testing"
	"time"
)

func TestStructuredIdentifiers(t *testing.T) {
	uscc := makeUSCC("91350211M000100X0")
	id18 := makeID18("11010519900101001")
	plate := "\u7ca4B12345"
	phone := "010" + "-" + "62345678"
	text := "统一社会信用代码 " + uscc + "；身份证 " + id18 +
		"；车辆 " + plate + "；座机 " + phone + "；邮箱 张三@qq.com。"
	spans := New().Scan(text)
	got := map[string]string{}
	for _, span := range spans {
		got[text[span.Start:span.End]] = span.Label
	}
	want := map[string]string{
		uscc:        LabelAccount,
		id18:        LabelAccount,
		plate:       LabelAccount,
		phone:       LabelPhone,
		"张三@qq.com": LabelAddress,
	}
	for value, label := range want {
		if got[value] != label {
			t.Errorf("%q: got label %q, want %q (all %v)", value, got[value], label, got)
		}
	}
	if len(spans) != len(want) {
		t.Errorf("spans = %+v, want %d", spans, len(want))
	}
	for _, span := range spans {
		if span.Start < 0 || span.End > len(text) || !utf8Boundary(text, span.Start, span.End) || span.Score <= 0 || span.Score > 1 {
			t.Errorf("invalid span %+v", span)
		}
	}
}

func TestRejectsLookalikes(t *testing.T) {
	invalidID := makeID18("11010519900230001") // 30 February
	for _, text := range []string{
		"code " + makeUSCC("91350211M000100X0") + "x",
		"id " + invalidID,
		"号码 010-123456789012345",
		"版本 1764316800123",
		"路径 /api/users/123456789012/profile",
	} {
		if spans := New().Scan(text); len(spans) != 0 {
			t.Errorf("%q found %+v", text, spans)
		}
	}
}

func TestUSCCChecksum(t *testing.T) {
	valid := makeUSCC("91350211M000100X0")
	if !validUSCC(valid) {
		t.Fatalf("generated USCC %q did not validate", valid)
	}
	bad := valid[:17] + string(rune(valid[17]^1))
	if validUSCC(bad) {
		t.Fatalf("changed USCC %q still validated", bad)
	}
}

func TestIDCardValidation(t *testing.T) {
	now := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
	valid := makeID18("11010519900101001")
	if !validID18(valid, now) {
		t.Fatalf("generated ID %q did not validate", valid)
	}
	bad := valid[:17] + "0"
	if valid[17] == '0' {
		bad = valid[:17] + "1"
	}
	if validID18(bad, now) {
		t.Error("a wrong checksum validated")
	}
	if validID18(makeID18("11010519900230001"), now) {
		t.Error("an impossible date validated")
	}
	if validID15("110105900101001", now) != true {
		t.Error("a valid 15-digit ID did not validate")
	}
	if validID15("110105900230001", now) {
		t.Error("an impossible date in a 15-digit ID validated")
	}
}

func TestBatchAndOverlaps(t *testing.T) {
	uscc := makeUSCC("91350211M000100X0")
	texts := []string{"", "x " + uscc + " y", uscc + " " + uscc}
	got := New().ScanBatch(texts)
	if len(got) != len(texts) || len(got[0]) != 0 || len(got[1]) != 1 || len(got[2]) != 2 {
		t.Fatalf("ScanBatch = %+v", got)
	}
	for _, spans := range got {
		for i := 1; i < len(spans); i++ {
			if spans[i].Start < spans[i-1].End {
				t.Fatalf("overlapping spans: %+v", spans)
			}
		}
	}
}

func makeUSCC(base string) string {
	const alphabet = "0123456789ABCDEFGHJKLMNPQRTUWXY"
	weights := [...]int{1, 3, 9, 27, 19, 26, 16, 17, 20, 29, 25, 13, 8, 24, 10, 30, 28}
	if len(base) != 17 {
		panic("USCC base must be 17 characters")
	}
	sum := 0
	for i, r := range base {
		n := strings.IndexRune(alphabet, r)
		if n < 0 {
			panic("invalid USCC base")
		}
		sum += weights[i] * n
	}
	return base + string(alphabet[(31-sum%31)%31])
}

func makeID18(base string) string {
	if len(base) != 17 {
		panic("ID base must be 17 characters")
	}
	weights := [...]int{7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2}
	const check = "10X98765432"
	sum := 0
	for i, r := range base {
		if r < '0' || r > '9' {
			panic("invalid ID base")
		}
		sum += int(r-'0') * weights[i]
	}
	return base + check[sum%11:sum%11+1]
}

func utf8Boundary(s string, a, b int) bool {
	return a >= 0 && b <= len(s) && a < b && !isContinuation(s[a]) && (b == len(s) || !isContinuation(s[b]))
}

func isContinuation(b byte) bool { return b&0xc0 == 0x80 }
