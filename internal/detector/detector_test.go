package detector

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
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

// A privacyRules pack reports each kind under its own label.
func TestRuleLabels(t *testing.T) {
	uscc := makeUSCC("91350211M000100X0")
	id18 := makeID18("11010519900101001")
	plate := "\u7ca4B12345"
	phone := "010" + "-" + "62345678"
	text := "统一社会信用代码 " + uscc + "；身份证 " + id18 +
		"；车辆 " + plate + "；座机 " + phone + "；邮箱 张三@qq.com。"
	spans := NewWith(RuleLabels()).Scan(text)
	got := map[string]string{}
	for _, span := range spans {
		got[text[span.Start:span.End]] = span.Label
	}
	want := map[string]string{
		uscc:        "USCC",
		id18:        "ID_CARD",
		plate:       "PLATE",
		phone:       "LANDLINE",
		"张三@qq.com": "EMAIL_CN",
	}
	for value, label := range want {
		if got[value] != label {
			t.Errorf("%q: got label %q, want %q (all %v)", value, got[value], label, got)
		}
	}
}

func TestExtendedRuleLabels(t *testing.T) {
	vin := makeVIN("LSVAA4180D2123456")
	imei := makeIMEI("86123456789012")
	text := "车架号 " + vin + "；IMEI: " + imei +
		"；验证码：123456；微信：alice_88；QQ号：123456789。"
	spans := NewWith(RuleLabels()).Scan(text)
	got := map[string]string{}
	for _, span := range spans {
		got[text[span.Start:span.End]] = span.Label
	}
	want := map[string]string{
		vin:         "VIN",
		imei:        "IMEI",
		"123456":    "OTP",
		"alice_88":  "WECHAT_ID",
		"123456789": "QQ",
	}
	for value, label := range want {
		if got[value] != label {
			t.Errorf("%q: got label %q, want %q (all %v)", value, got[value], label, got)
		}
	}
	if len(spans) != len(want) {
		t.Errorf("spans = %+v, want %d", spans, len(want))
	}
}

func TestContextRulesRejectLookalikes(t *testing.T) {
	validIMEI := makeIMEI("86123456789012")
	badIMEI := validIMEI[:14] + string(byte((validIMEI[14]-'0'+1)%10+'0'))
	vin := makeVIN("LSVAA4180D2123456")
	badVIN := vin[:8] + "0" + vin[9:]
	if badVIN == vin {
		badVIN = vin[:8] + "1" + vin[9:]
	}
	for _, text := range []string{
		"验证码已发送，3 分钟内有效",
		"验证码：" + "138" + "00138000",
		"微信 WeChat",
		"QQ音乐",
		"QQ 1234",
		"wxid_abc",
		"IMEI：" + badIMEI,
		badVIN,
	} {
		if spans := NewWith(RuleLabels()).Scan(text); len(spans) != 0 {
			t.Errorf("%q found %+v", text, spans)
		}
	}
	if spans := NewWith(RuleLabels()).Scan("车架号：" + badVIN); len(spans) != 1 || spans[0].Label != "VIN" {
		t.Errorf("keyword VIN found %+v", spans)
	}
}

func TestAdditionalIdentifiers(t *testing.T) {
	uscc := strings.ToLower(makeUSCC("91350211M000100X0"))
	plate := "\u7ca4B\u00b712345"
	phone := "+" + "86 21 " + "62345678"
	phone2 := "0755-" + "23456789"
	qq := "123456" + "789"
	text := "信用代码 " + uscc + "；车牌 " + plate +
		"；座机 " + phone + "；备用 " + phone2 + "；QQ: " + qq
	spans := NewWith(RuleLabels()).Scan(text)
	got := map[string]string{}
	for _, span := range spans {
		got[text[span.Start:span.End]] = span.Label
	}
	want := map[string]string{
		uscc:   "USCC",
		plate:  "PLATE",
		phone:  "LANDLINE",
		phone2: "LANDLINE",
		qq:     "QQ",
	}
	for value, label := range want {
		if got[value] != label {
			t.Errorf("%q: got label %q, want %q (all %v)", value, got[value], label, got)
		}
	}
	if len(spans) != len(want) {
		t.Errorf("spans = %+v, want %d", spans, len(want))
	}
}

func TestOTPForms(t *testing.T) {
	d := NewWith(RuleLabels())
	for _, text := range []string{
		"验证码：123456",
		"您的短信验证码为 654321，请勿泄露",
		"验证码是：654321",
		"OTP: 87654321",
		"OTP is: 135790",
		"123456 是您的登录验证码",
	} {
		spans := d.Scan(text)
		if len(spans) != 1 || spans[0].Label != "OTP" {
			t.Errorf("%q found %+v", text, spans)
		}
	}
}

func TestIMEIAndWeChatForms(t *testing.T) {
	d := NewWith(RuleLabels())
	imei := makeIMEI("86123456789012")
	for _, text := range []string{
		"IMEI " + imei,
		"IMEI1: " + imei,
		"IMEI is " + imei,
		"设备识别码：" + imei,
	} {
		spans := d.Scan(text)
		if len(spans) != 1 || spans[0].Label != "IMEI" || text[spans[0].Start:spans[0].End] != imei {
			t.Errorf("%q found %+v", text, spans)
		}
	}
	for _, text := range []string{
		"微信号 alicewang",
		"WeChat ID alicewang",
		"WeChat ID: alicewang",
		"vx: alicewang",
		"wxid_abc123456",
	} {
		spans := d.Scan(text)
		if len(spans) != 1 || spans[0].Label != "WECHAT_ID" {
			t.Errorf("%q found %+v", text, spans)
		}
	}
	for _, text := range []string{"+86 13800138000", "+8613800138000"} {
		if spans := d.Scan(text); len(spans) != 0 {
			t.Errorf("mobile %q found %+v", text, spans)
		}
	}
}

func TestOTPAndCVVEdgeCases(t *testing.T) {
	d := NewWith(RuleLabels())
	for _, tc := range []struct {
		text, value, label string
	}{
		{"验证码：1234-5678", "1234-5678", "OTP"},
		{"短信校验码：123456", "123456", "OTP"},
		{"123456 是您的登录验证码", "123456", "OTP"},
		{"CVV: 123", "123", "CVV"},
		{"CVC 1234", "1234", "CVV"},
		{"安全码：" + "321", "321", "CVV"},
		{"security code: 456", "456", "CVV"},
	} {
		requireSingleSpan(t, d, tc.text, tc.value, tc.label)
	}
	for _, text := range []string{
		"校验码：123456",
		"1234是公司的验证码规则",
		"这里不是验证码：123456",
		"OTP123456",
		"验证码：1234-5678-9012",
		"CVV: 12345",
		"这里不是安全码：123",
	} {
		if spans := d.Scan(text); len(spans) != 0 {
			t.Errorf("%q found %+v", text, spans)
		}
	}
}

func TestICCIDRules(t *testing.T) {
	short := makeICCID("898600123456789012")
	long := makeICCID("8986001234567890123")
	if len(short) != 19 || len(long) != 20 || !validICCID(short) || !validICCID(long) {
		t.Fatalf("bad ICCID fixtures: %q %q", short, long)
	}
	bad := long[:19] + string(byte((long[19]-'0'+1)%10+'0'))
	if validICCID(bad) {
		t.Fatalf("changed ICCID %q still validated", bad)
	}
	d := NewWith(RuleLabels())
	requireSingleSpan(t, d, "ICCID: "+short, short, "ICCID")
	requireSingleSpan(t, d, "SIM卡号："+long, long, "ICCID")
	requireSingleSpan(t, d, "SIM 卡："+short, short, "ICCID")
	requireSingleSpan(t, d, "SIM card: "+short, short, "ICCID")
	requireSingleSpan(t, d, "SIM card number: "+long, long, "ICCID")
	requireSingleSpan(t, d, long, long, "ICCID")

	nonChinaBare := makeICCID("898512345678901234")
	if !validICCID(nonChinaBare) {
		t.Fatalf("fixture %q should have a valid Luhn checksum", nonChinaBare)
	}
	non89 := makeICCID("871600123456789012")
	for _, text := range []string{
		"ICCID：" + bad,
		"ICCID：" + long + "0",
		"ICCID：" + non89,
		nonChinaBare,
		"18986001234567890123",
	} {
		if spans := d.Scan(text); len(spans) != 0 {
			t.Errorf("%q found %+v", text, spans)
		}
	}
}

func TestIMEIAndIDConflict(t *testing.T) {
	imei := makeIMEI("11010590010100")
	now := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
	if !validID15(imei, now) {
		t.Fatalf("fixture %q is not a valid 15-digit ID", imei)
	}
	d := NewWith(RuleLabels())
	requireSingleSpan(t, d, "IMEI: "+imei, imei, "IMEI")
	requireSingleSpan(t, d, "身份证: "+imei, imei, "ID_CARD")
	if spans := d.Scan("IMEI: 000000000000000"); len(spans) != 0 {
		t.Errorf("zero IMEI found %+v", spans)
	}
}

func TestWeChatAndQQEdgeCases(t *testing.T) {
	d := NewWith(RuleLabels())
	requireSingleSpan(t, d, "微信：alice_88", "alice_88", "WECHAT_ID")
	requireSingleSpan(t, d, "vx号：alice_88", "alice_88", "WECHAT_ID")
	requireSingleSpan(t, d, "WeChat ID Number: alice88", "alice88", "WECHAT_ID")
	requireSingleSpan(t, d, "微信alice_88", "alice_88", "WECHAT_ID")
	requireSingleSpan(t, d, "wxid_abc123456-extra", "wxid_abc123456-extra", "WECHAT_ID")
	requireSingleSpan(t, d, "QQ: 10000", "10000", "QQ")
	requireSingleSpan(t, d, "QQ号 10000", "10000", "QQ")
	requireSingleSpan(t, d, "QQ群 12345678", "12345678", "QQ")
	requireSingleSpan(t, d, "QQ group number: 123456", "123456", "QQ")
	requireSingleSpan(t, d, "QQ群 number: 123456", "123456", "QQ")
	requireSingleSpan(t, d, "QQ number: 12345", "12345", "QQ")
	requireSingleSpan(t, d, "QQ account: 12345678", "12345678", "QQ")
	for _, text := range []string{
		"WeChat Store2024",
		"vx release2024",
		"wx config2024",
		"微信Android12",
		"微信：" + "abcdefghijklmnopqrst-extra",
		"QQ 10000",
		"QQ音乐",
		"QQ号：123456789012",
		"QQ: 123456-7",
	} {
		if spans := d.Scan(text); len(spans) != 0 {
			t.Errorf("%q found %+v", text, spans)
		}
	}
}

func TestTravelDocumentRules(t *testing.T) {
	d := NewWith(RuleLabels())
	homeShort := "H12345678"
	homeLong := "M8765432101"
	taiwan := "87654321"
	hkOld := "C12345678"
	hkNew := "CA1234567"
	tw := "L12345678"
	requireSingleSpan(t, d, "回乡证："+homeShort, homeShort, "TRAVEL_DOCUMENT")
	requireSingleSpan(t, d, "港澳居民来往内地通行证号码："+homeLong, homeLong, "TRAVEL_DOCUMENT")
	requireSingleSpan(t, d, "台胞证："+taiwan, taiwan, "TRAVEL_DOCUMENT")
	requireSingleSpan(t, d, "往来港澳通行证 "+hkOld, hkOld, "TRAVEL_DOCUMENT")
	requireSingleSpan(t, d, "往来港澳通行证："+hkNew, hkNew, "TRAVEL_DOCUMENT")
	requireSingleSpan(t, d, "往来台湾通行证："+tw, tw, "TRAVEL_DOCUMENT")
	requireSingleSpan(t, d, "往来港澳通行证：W12345678", "W12345678", "TRAVEL_DOCUMENT")
	for _, text := range []string{
		homeShort,
		"台胞证：" + taiwan + "9",
		"回乡证：H123456789",
		"不是台胞证：" + taiwan,
		"往来港澳通行证：D12345678",
		"往来港澳通行证：" + hkNew + "8",
		"往来港澳通行证：CI1234567",
		"往来港澳通行证：CO1234567",
	} {
		if spans := d.Scan(text); len(spans) != 0 {
			t.Errorf("%q found %+v", text, spans)
		}
	}
}

func TestHKIDRules(t *testing.T) {
	for _, valid := range []string{"A123456(3)", "AB987654(3)"} {
		if !validHKID(valid) {
			t.Errorf("known valid HKID %q rejected", valid)
		}
	}
	if validHKID("A123456(4)") {
		t.Error("a wrong HKID check digit validated")
	}
	hkid := makeHKID("A", "123456")
	hkidTwo := makeHKID("AB", "987654")
	fullwidth := strings.NewReplacer("(", "（", ")", "）").Replace(hkid)
	unparenthesized := strings.NewReplacer("(", "", ")", "").Replace(hkid)
	bad := flipHKIDCheck(hkid)
	d := NewWith(RuleLabels())
	requireSingleSpan(t, d, "香港身份证："+hkid, hkid, "HKID")
	requireSingleSpan(t, d, "HKID号："+hkidTwo, hkidTwo, "HKID")
	requireSingleSpan(t, d, "我的香港身份证是"+unparenthesized, unparenthesized, "HKID")
	requireSingleSpan(t, d, hkid, hkid, "HKID")
	requireSingleSpan(t, d, strings.ToLower(hkid), strings.ToLower(hkid), "HKID")
	requireSingleSpan(t, d, fullwidth, fullwidth, "HKID")
	requireSingleSpan(t, New(), "HKID："+hkid, hkid, LabelAccount)
	for _, text := range []string{
		"香港身份证：" + bad,
		unparenthesized,
		"不是HKID：" + hkid,
	} {
		if spans := d.Scan(text); len(spans) != 0 {
			t.Errorf("%q found %+v", text, spans)
		}
	}
}

func TestTaiwanIDRules(t *testing.T) {
	for _, valid := range []string{"A123456789", "A823456783"} {
		if !validTWID(valid) {
			t.Errorf("known valid TWID %q rejected", valid)
		}
	}
	if validTWID("A123456780") {
		t.Error("a wrong TWID check digit validated")
	}
	national := makeTWID("A12345678")
	arc := makeTWID("A82345678")
	bad := flipTWIDCheck(national)
	d := NewWith(RuleLabels())
	requireSingleSpan(t, d, "台湾身份证："+national, national, "TW_ID")
	requireSingleSpan(t, d, "新式统一证号："+arc, arc, "TW_ID")
	requireSingleSpan(t, d, "台湾居留证统一证号："+arc, arc, "TW_ID")
	requireSingleSpan(t, d, national, national, "TW_ID")
	requireSingleSpan(t, d, strings.ToLower(national), strings.ToLower(national), "TW_ID")
	requireSingleSpan(t, d, "TWID: "+strings.ToLower(arc), strings.ToLower(arc), "TW_ID")
	requireSingleSpan(t, New(), national, national, LabelAccount)
	requireSingleSpan(t, d, "微信："+national, national, "WECHAT_ID")
	for _, text := range []string{
		"台湾身份证：" + bad,
		"不是台湾身份证：" + national,
	} {
		if spans := d.Scan(text); len(spans) != 0 {
			t.Errorf("%q found %+v", text, spans)
		}
	}
}

func TestIDCardBeatsUSCC(t *testing.T) {
	var colliding string
	for seq := 1; seq < 1000; seq++ {
		candidate := makeID18("11010519900101" + fmt.Sprintf("%03d", seq))
		if validUSCC(candidate) {
			colliding = candidate
			break
		}
	}
	if colliding == "" {
		t.Fatal("no ID/USCC collision fixture found")
	}
	d := NewWith(RuleLabels())
	requireSingleSpan(t, d, "统一社会信用代码："+colliding, colliding, "USCC")
	requireSingleSpan(t, d, "身份证："+colliding, colliding, "ID_CARD")
	requireSingleSpan(t, d, "身份证号："+colliding, colliding, "ID_CARD")
	requireSingleSpan(t, d, colliding, colliding, "ID_CARD")
	uscc := makeUSCC("91330100MA2B7X8Y9")
	requireSingleSpan(t, d, "信用代码："+uscc, uscc, "USCC")
}

func TestVINNegation(t *testing.T) {
	vin := makeVIN("LSVAA4180D2123456")
	bad := vin[:8] + "0" + vin[9:]
	if bad == vin {
		bad = vin[:8] + "1" + vin[9:]
	}
	d := NewWith(RuleLabels())
	if spans := d.Scan("不是车架号：" + bad); len(spans) != 0 {
		t.Errorf("negated invalid VIN found %+v", spans)
	}
	if spans := d.Scan("不是车架号：" + vin); len(spans) != 0 {
		t.Errorf("negated valid VIN found %+v", spans)
	}
	requireSingleSpan(t, d, "车架号："+bad, bad, "VIN")
	requireSingleSpan(t, d, vin, vin, "VIN")
}

func TestCJLabelsAfterASCII(t *testing.T) {
	imei := makeIMEI("86123456789012")
	home := "H" + "87654321"
	d := NewWith(RuleLabels())
	requireSingleSpan(t, d, "SMS验证码：123456", "123456", "OTP")
	requireSingleSpan(t, d, "SN设备识别码："+imei, imei, "IMEI")
	requireSingleSpan(t, d, "PDF回乡证："+home, home, "TRAVEL_DOCUMENT")
	if spans := d.Scan("fakeIMEI: " + imei); len(spans) != 0 {
		t.Errorf("ascii keyword inside a word found %+v", spans)
	}
}

func TestLabelSuffixesAndWeChatVariants(t *testing.T) {
	imei := makeIMEI("86123456789012")
	iccid := makeICCID("898600123456789012")
	d := NewWith(RuleLabels())
	requireSingleSpan(t, d, "IMEI号："+imei, imei, "IMEI")
	requireSingleSpan(t, d, "IMEI号码："+imei, imei, "IMEI")
	requireSingleSpan(t, d, "ICCID号："+iccid, iccid, "ICCID")
	requireSingleSpan(t, d, "WeChat号：alicewang", "alicewang", "WECHAT_ID")
	requireSingleSpan(t, d, "WeChat account alicewang", "alicewang", "WECHAT_ID")
	requireSingleSpan(t, d, "微信账号：alicewang", "alicewang", "WECHAT_ID")
	requireSingleSpan(t, d, "vx号码：alice_88", "alice_88", "WECHAT_ID")
}

func TestEmailStopsBeforeSentencePeriod(t *testing.T) {
	d := NewWith(RuleLabels())
	requireSingleSpan(t, d, "联系 张三@example.com. 后续", "张三@example.com", "EMAIL_CN")
}

func TestChoosePrefersLongerSpan(t *testing.T) {
	got := choose([]Span{
		{Start: 0, End: 8, Label: "SHORT", Score: 0.99},
		{Start: 0, End: 10, Label: "LONG", Score: 0.90},
	})
	if len(got) != 1 || got[0].Label != "LONG" {
		t.Fatalf("choose = %+v, want the longer span", got)
	}
}

func TestVINContextWindows(t *testing.T) {
	vin := makeVIN("LSVAA4180D2123456")
	bad := vin[:8] + "0" + vin[9:]
	if bad == vin {
		bad = vin[:8] + "1" + vin[9:]
	}
	d := NewWith(RuleLabels())
	lower := strings.ToLower(vin)
	requireSingleSpan(t, d, "车架号："+lower, lower, "VIN")
	if spans := d.Scan("车架号" + strings.Repeat(" ", 64) + bad); len(spans) != 1 || spans[0].Label != "VIN" {
		t.Errorf("VIN at 64 bytes found %+v", spans)
	}
	if spans := d.Scan("车架号" + strings.Repeat(" ", 65) + bad); len(spans) != 0 {
		t.Errorf("VIN at 65 bytes found %+v", spans)
	}
	if spans := d.Scan(bad + strings.Repeat(" ", 24) + "VIN"); len(spans) != 1 || spans[0].Label != "VIN" {
		t.Errorf("VIN before keyword at 24 bytes found %+v", spans)
	}
	if spans := d.Scan(bad + strings.Repeat(" ", 25) + "VIN"); len(spans) != 0 {
		t.Errorf("VIN before keyword at 25 bytes found %+v", spans)
	}
	var dense strings.Builder
	for i := 0; i < 200; i++ {
		dense.WriteString("车架号 ")
		dense.WriteString(bad)
		dense.WriteString("；")
	}
	if spans := d.Scan(dense.String()); len(spans) != 200 {
		t.Fatalf("dense invalid VIN contexts found %d spans, want 200", len(spans))
	}
}

func TestIDCardValidationExtended(t *testing.T) {
	now := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
	id83 := makeID18("83010519900101001")
	if !validID18(id83, now) {
		t.Fatalf("valid 83-prefix ID %q rejected", id83)
	}
	requireSingleSpan(t, NewWith(RuleLabels()), "台湾居民居住证："+id83, id83, "ID_CARD")
	if validID15("110105900101000", now) {
		t.Error("a zero sequence code in a 15-digit ID validated")
	}
}

func TestManifestMatchesRuleLabels(t *testing.T) {
	data, err := os.ReadFile("../../package.json")
	if err != nil {
		t.Fatal(err)
	}
	var pkg struct {
		Magpie struct {
			PrivacyRules struct {
				Categories []struct {
					ID    string `json:"id"`
					Label string `json:"label"`
				} `json:"categories"`
			} `json:"privacyRules"`
		} `json:"magpie"`
	}
	if err := json.Unmarshal(data, &pkg); err != nil {
		t.Fatal(err)
	}
	labels := RuleLabels()
	want := map[string]string{
		labels.USCC: "uscc", labels.IDCard: "idcard", labels.Plate: "plate",
		labels.Landline: "landline", labels.Email: "email", labels.VIN: "vin",
		labels.IMEI: "imei", labels.ICCID: "iccid", labels.OTP: "otp", labels.CVV: "cvv",
		labels.WeChat: "wechat", labels.QQ: "qq", labels.TravelDocument: "travel_document",
		labels.HKID: "hkid", labels.TWID: "tw_id", labels.APIKey: "api_key",
		labels.CryptoAddress: "crypto_address", labels.CryptoKey: "crypto_private_key",
		labels.CryptoSeed: "crypto_seed",
	}
	labelRE := regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,23}$`)
	idRE := regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	seenID, seenLabel := map[string]bool{}, map[string]bool{}
	if len(pkg.Magpie.PrivacyRules.Categories) != len(want) {
		t.Fatalf("manifest has %d categories, detector has %d", len(pkg.Magpie.PrivacyRules.Categories), len(want))
	}
	for _, c := range pkg.Magpie.PrivacyRules.Categories {
		if !idRE.MatchString(c.ID) || seenID[c.ID] {
			t.Errorf("bad or duplicate category id %q", c.ID)
		}
		if !labelRE.MatchString(c.Label) || seenLabel[c.Label] {
			t.Errorf("bad or duplicate category label %q", c.Label)
		}
		if want[c.Label] == "" {
			t.Errorf("manifest label %q is not emitted by the detector", c.Label)
		} else if want[c.Label] != c.ID {
			t.Errorf("manifest category %q has label %q, want id %q", c.ID, c.Label, want[c.Label])
		}
		seenID[c.ID], seenLabel[c.Label] = true, true
	}
	for label := range want {
		if !seenLabel[label] {
			t.Errorf("detector label %q is missing from the manifest", label)
		}
	}
}

func TestVINAndIMEIChecksums(t *testing.T) {
	vin := makeVIN("LSVAA4180D2123456")
	if !validVIN(vin) {
		t.Fatalf("generated VIN %q did not validate", vin)
	}
	if !validVIN("1M8GDM9AXKP042788") {
		t.Fatal("a known valid VIN did not validate")
	}
	badVIN := vin[:8] + "0" + vin[9:]
	if vin[8] == '0' {
		badVIN = vin[:8] + "1" + vin[9:]
	}
	if validVIN(badVIN) {
		t.Fatalf("changed VIN %q still validated", badVIN)
	}
	imei := makeIMEI("86123456789012")
	if !validLuhn(imei) {
		t.Fatalf("generated IMEI %q did not validate", imei)
	}
	if !validLuhn("490154203237518") {
		t.Fatal("a known valid IMEI did not validate")
	}
	bad := imei[:14] + string(byte((imei[14]-'0'+1)%10+'0'))
	if validLuhn(bad) {
		t.Fatalf("changed IMEI %q still validated", bad)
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
	if validID18(makeID18("11010520270101001"), now) {
		t.Error("a future birth date validated")
	}
	if validID18(makeID18("11010519900101000"), now) {
		t.Error("a zero sequence code validated")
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

func requireSingleSpan(t *testing.T, d *Detector, text, value, label string) {
	t.Helper()
	spans := d.Scan(text)
	if len(spans) != 1 || spans[0].Label != label || text[spans[0].Start:spans[0].End] != value {
		t.Errorf("%q: spans = %+v, want %q/%s", text, spans, value, label)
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

func makeVIN(base string) string {
	if len(base) != 17 {
		panic("VIN base must be 17 characters")
	}
	values := map[byte]int{
		'0': 0, '1': 1, '2': 2, '3': 3, '4': 4, '5': 5, '6': 6, '7': 7, '8': 8, '9': 9,
		'A': 1, 'B': 2, 'C': 3, 'D': 4, 'E': 5, 'F': 6, 'G': 7, 'H': 8,
		'J': 1, 'K': 2, 'L': 3, 'M': 4, 'N': 5, 'P': 7, 'R': 9,
		'S': 2, 'T': 3, 'U': 4, 'V': 5, 'W': 6, 'X': 7, 'Y': 8, 'Z': 9,
	}
	weights := [...]int{8, 7, 6, 5, 4, 3, 2, 10, 0, 9, 8, 7, 6, 5, 4, 3, 2}
	sum := 0
	for i := 0; i < 17; i++ {
		if i == 8 {
			continue
		}
		v, ok := values[base[i]]
		if !ok {
			panic("invalid VIN base")
		}
		sum += v * weights[i]
	}
	rem := sum % 11
	check := byte('0' + rem)
	if rem == 10 {
		check = 'X'
	}
	b := []byte(base)
	b[8] = check
	return string(b)
}

func makeHKID(letters, digits string) string {
	if len(letters) < 1 || len(letters) > 2 || len(digits) != 6 {
		panic("invalid HKID fixture")
	}
	values := make([]int, 9)
	if len(letters) == 1 {
		values[0] = 36
		values[1] = int(letters[0]-'A') + 10
	} else {
		values[0] = int(letters[0]-'A') + 10
		values[1] = int(letters[1]-'A') + 10
	}
	for i := 0; i < 6; i++ {
		values[2+i] = int(digits[i] - '0')
	}
	weights := [...]int{9, 8, 7, 6, 5, 4, 3, 2}
	sum := 0
	for i := 0; i < 8; i++ {
		sum += values[i] * weights[i]
	}
	check := (11 - sum%11) % 11
	checkText := string(rune('0' + check))
	if check == 10 {
		checkText = "A"
	}
	return letters + digits + "(" + checkText + ")"
}

func flipHKIDCheck(value string) string {
	runes := []rune(value)
	if runes[len(runes)-2] == '0' {
		runes[len(runes)-2] = '1'
	} else {
		runes[len(runes)-2] = '0'
	}
	return string(runes)
}

func makeTWID(base string) string {
	if len(base) != 9 || base[0] < 'A' || base[0] > 'Z' {
		panic("invalid TWID fixture")
	}
	code := twidLetterValues[base[0]-'A']
	sum := code/10 + (code%10)*9
	weights := [...]int{8, 7, 6, 5, 4, 3, 2, 1}
	for i := 0; i < 8; i++ {
		sum += int(base[i+1]-'0') * weights[i]
	}
	return base + string(rune('0'+(10-sum%10)%10))
}

func flipTWIDCheck(value string) string {
	b := []byte(value)
	b[len(b)-1] = '0' + (b[len(b)-1]-'0'+1)%10
	return string(b)
}

func makeIMEI(base string) string {
	if len(base) != 14 {
		panic("IMEI base must be 14 digits")
	}
	return makeLuhn(base)
}

func makeICCID(base string) string {
	if len(base) != 18 && len(base) != 19 {
		panic("ICCID base must be 18 or 19 digits")
	}
	return makeLuhn(base)
}

func makeLuhn(base string) string {
	sum := 0
	double := true
	for i := len(base) - 1; i >= 0; i-- {
		n := int(base[i] - '0')
		if n < 0 || n > 9 {
			panic("invalid Luhn base")
		}
		if double {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		sum += n
		double = !double
	}
	return base + string(byte((10-sum%10)%10+'0'))
}

func utf8Boundary(s string, a, b int) bool {
	return a >= 0 && b <= len(s) && a < b && !isContinuation(s[a]) && (b == len(s) || !isContinuation(s[b]))
}

func isContinuation(b byte) bool { return b&0xc0 == 0x80 }
