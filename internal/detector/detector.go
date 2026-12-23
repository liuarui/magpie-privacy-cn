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
	LabelSecret  = "secret"
)

// Labels are what each kind of value is reported as. Magpie's privacy-model
// protocol has one fixed set; a privacyRules pack declares its own.
type Labels struct {
	USCC           string
	IDCard         string
	Plate          string
	Landline       string
	Email          string
	VIN            string
	IMEI           string
	ICCID          string
	OTP            string
	CVV            string
	WeChat         string
	QQ             string
	TravelDocument string
	HKID           string
	TWID           string
	APIKey         string
	CryptoAddress  string
	CryptoKey      string
	CryptoSeed     string
}

// LegacyLabels are the privacyModels names Magpie understands. Older Magpie
// releases pass these spans through neural-model post-filters, so legacy
// coverage is best-effort; privacyRules is the full path.
func LegacyLabels() Labels {
	return Labels{
		USCC:           LabelAccount,
		IDCard:         LabelAccount,
		Plate:          LabelAccount,
		Landline:       LabelPhone,
		Email:          LabelAddress,
		VIN:            LabelAccount,
		IMEI:           LabelAccount,
		ICCID:          LabelAccount,
		OTP:            LabelSecret,
		CVV:            LabelSecret,
		WeChat:         LabelAccount,
		QQ:             LabelAccount,
		TravelDocument: LabelAccount,
		HKID:           LabelAccount,
		TWID:           LabelAccount,
		APIKey:         LabelSecret,
		CryptoAddress:  LabelSecret,
		CryptoKey:      LabelSecret,
		CryptoSeed:     LabelSecret,
	}
}

// RuleLabels are the privacyRules labels, one per switch.
func RuleLabels() Labels {
	return Labels{
		USCC:           "USCC",
		IDCard:         "ID_CARD",
		Plate:          "PLATE",
		Landline:       "LANDLINE",
		Email:          "EMAIL_CN",
		VIN:            "VIN",
		IMEI:           "IMEI",
		ICCID:          "ICCID",
		OTP:            "OTP",
		CVV:            "CVV",
		WeChat:         "WECHAT_ID",
		QQ:             "QQ",
		TravelDocument: "TRAVEL_DOCUMENT",
		HKID:           "HKID",
		TWID:           "TW_ID",
		APIKey:         "API_KEY",
		CryptoAddress:  "CRYPTO_ADDRESS",
		CryptoKey:      "CRYPTO_PRIVATE_KEY",
		CryptoSeed:     "CRYPTO_SEED",
	}
}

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
type Detector struct{ labels Labels }

func New() *Detector { return &Detector{labels: LegacyLabels()} }

// NewWith is a detector whose spans carry l's labels.
func NewWith(l Labels) *Detector {
	if l.USCC == "" {
		l = LegacyLabels()
	}
	return &Detector{labels: l}
}

const otpKeywords = `短信验证码|短信驗證碼|短信校验码|短信校驗碼|动态验证码|動態驗證碼|验证码|驗證碼|动态码|動態碼|确认码|確認碼|认证码|認證碼|短信码|短信碼|一次性密码|一次性密碼|OTP|verification[ \t]+code|verification[ \t]+token|authentication[ \t]+code|auth[ \t]+code|2FA[ \t]+code|login[ \t]+code|one-time[ \t]+code`

var (
	usccRe           = regexp.MustCompile(`[0-9A-HJ-NPQRTUWXYa-hj-npqrtuwxy]{18}`)
	id18Re           = regexp.MustCompile(`[1-9][0-9]{5}[0-9]{11}[0-9Xx]`)
	id15Re           = regexp.MustCompile(`[1-9][0-9]{14}`)
	plateRe          = regexp.MustCompile(`(?:京|津|沪|渝|冀|豫|云|辽|黑|湘|皖|鲁|新|苏|浙|赣|鄂|桂|甘|晋|蒙|陕|吉|闽|贵|粤|青|藏|川|宁|琼)[A-HJ-NP-Z][·•・\- ]?[A-HJ-NP-Z0-9]{4,6}[挂学警港澳]?`)
	landlineRe       = regexp.MustCompile(`(?:(?:\+?86|0086)[ -]?(?:\(0?(?:10|2[0-9]|[3-9][0-9]{2})\)|0?(?:10|2[0-9]|[3-9][0-9]{2}))|(?:\((?:0(?:10|2[0-9]|[3-9][0-9]{2}))\)|0(?:10|2[0-9]|[3-9][0-9]{2})))[ -]?[2-9][0-9]{6,7}`)
	vinRe            = regexp.MustCompile(`[A-HJ-NPR-Z0-9a-hj-npr-z]{17}`)
	vinCtxRe         = regexp.MustCompile(`(?i)(?:\bVIN\b|车架号|車架號|车辆识别代号|車輛識別代號|车辆识别代码|車輛識別代碼|车辆识别号|車輛識別號)`)
	imeiRe           = regexp.MustCompile(`(?i)(?:IMEI(?:1|2)?|设备识别码|設備識別碼|国际移动设备识别码|國際移動設備識別碼)(?:[ \t]*(?:号码|號碼|号|號|码|碼))?[ \t]*(?:[:：=][ \t]*|[为為是][ \t]*[:：]?[ \t]*|is[ \t]*[:：]?[ \t]*|[ \t]+)["'“「]?([0-9]{15})`)
	iccidRe          = regexp.MustCompile(`(?i)(?:ICCID|集成电路卡识别码|集成電路卡識別碼|SIM[ \t]*卡|SIM[ \t]+card(?:[ \t]+(?:number|no\.?|id))?|SIM(?:[ \t]*(?:number|no\.?|id))?)(?:[ \t]*(?:号码|號碼|号|號|码|碼))?[ \t]*(?:[:：=][ \t]*|[为為是][ \t]*[:：]?[ \t]*|is[ \t]*[:：]?[ \t]*|[ \t]+)["'“「]?([0-9]{19,20})`)
	iccidBareRe      = regexp.MustCompile(`89[0-9]{17,18}`)
	otpRe            = regexp.MustCompile(`(?i)(` + otpKeywords + `)[ \t]*(?:[:：=][ \t]*|[为為是][ \t]*[:：]?[ \t]*|is[ \t]*[:：]?[ \t]*|was[ \t]*[:：]?[ \t]*)?(["'“「]?)([0-9]{4,8})`)
	otpHyphenRe      = regexp.MustCompile(`(?i)(` + otpKeywords + `)[ \t]*(?:[:：=][ \t]*|[为為是][ \t]*[:：]?[ \t]*|is[ \t]*[:：]?[ \t]*|was[ \t]*[:：]?[ \t]*)?["'“「]?([0-9]{2,4})[-‑–—]([0-9]{2,4})`)
	cvvRe            = regexp.MustCompile(`(?i)(银行卡安全码|銀行卡安全碼|信用卡安全码|信用卡安全碼|卡安全码|卡安全碼|安全码|安全碼|CVV2?|CVC2?|card[ \t]+verification[ \t]+(?:value|code)|card[ \t]+security[ \t]+code|security[ \t]+code)[ \t]*(?:[:：=][ \t]*|[为為是][ \t]*[:：]?[ \t]*|is[ \t]*[:：]?[ \t]*|was[ \t]*[:：]?[ \t]*)?(["'“「]?)([0-9]{3,4})`)
	otpFirstRe       = regexp.MustCompile(`(?i)([0-9]{4,8})[ \t]*(?:是|为|為)[ \t]*(?:(?:您|你)的?[ \t]*)?(?:(?:短信|登录|登入|动态|動態|注册|註冊|身份|手机|手機|邮箱|郵箱|安全)?[ \t]*(?:验证码|驗證碼|动态码|動態碼|确认码|確認碼|认证码|認證碼|一次性密码|一次性密碼)|OTP)`)
	wechatKeywordRe  = regexp.MustCompile(`(?i)微信号码|微信号|微信[ \t]*号|微信[ \t]*號|微信[ \t]*ID|微信號|WeChat[ \t]*ID|Weixin[ \t]*ID|WeChat|Weixin|vx[ \t]*号|vx[ \t]*號|wx[ \t]*号|wx[ \t]*號|微信|vx|wx`)
	wxidRe           = regexp.MustCompile(`(?i)wxid_[A-Za-z0-9_-]+`)
	qqKeywordRe      = regexp.MustCompile(`(?i)(?:腾讯[ \t]*)?QQ(?:[ \t]*(?:(?:群号码|群號碼|群号|群號|群|号码|號碼|号|號)|(?:number|account|group|id)\b))?(?:[ \t]+(?:number|num|no\.?|account|id)\b)?`)
	travelHomeRe     = regexp.MustCompile(`(?i)(?:港澳居民来往内地通行证|港澳居民來往內地通行證|回乡证|回鄉證|Home[ \t]+Return[ \t]+Permit)(?:[ \t]*(?:号码|號碼|号|號))?[ \t]*(?:[:：=][ \t]*|[为為是][ \t]*[:：]?[ \t]*)?["'“「]?([HM][0-9]{8}(?:[0-9]{2})?)`)
	travelTaiwanRe   = regexp.MustCompile(`(?i)(?:台湾居民来往大陆通行证|台灣居民來往大陸通行證|台胞证|台胞證|Taiwan[ \t]+Compatriot[ \t]+Permit)(?:[ \t]*(?:号码|號碼|号|號))?[ \t]*(?:[:：=][ \t]*|[为為是][ \t]*[:：]?[ \t]*)?["'“「]?([0-9]{8})`)
	travelMainlandRe = regexp.MustCompile(`(?i)(?:大陆居民往来台湾通行证|大陸居民往來台灣通行證|大陸居民往來臺灣通行證|往来港澳通行证|往來港澳通行證|往来台湾通行证|往來台灣通行證|往來臺灣通行證|港澳通行证|港澳通行證|台湾通行证|台灣通行證|臺灣通行證)(?:[ \t]*(?:号码|號碼|号|號))?[ \t]*(?:[:：=][ \t]*|[为為是][ \t]*[:：]?[ \t]*)?["'“「]?((?:C(?:[A-HJ-NP-RS-Z][0-9]{7}|[0-9]{8}))|(?:[LTW][0-9]{8}))`)
	hkidLabeledRe    = regexp.MustCompile(`(?i)(?:香港(?:永久性)?(?:居民)?身[份分][证證]|HKID|Hong[ \t]+Kong[ \t]+ID(?:entity)?(?:[ \t]+Card)?)(?:[ \t]*(?:号码|號碼|号|號|number|no\.?))?[ \t]*(?:[:：=][ \t]*|[为為是][ \t]*[:：]?[ \t]*|is[ \t]*[:：]?[ \t]*)?["'“「]?((?:[A-Za-z]{1,2}[0-9]{6})(?:\([0-9A-Za-z]\)|（[0-9A-Za-z]）|[0-9A-Za-z]))`)
	hkidBareRe       = regexp.MustCompile(`(?i)[A-Z]{1,2}[0-9]{6}(?:\([0-9A-Z]\)|（[0-9A-Z]）)`)
	twidLabeledRe    = regexp.MustCompile(`(?i)(?:(?:台湾|台灣)(?:地区|地區)?(?:居民)?(?:身[份分][证證]|居留[证證])|中華民國國民身[份分]證|身[份分][證证]統一[編编]號|(?:新式)?(?:統一|统一)[證证][號号]|(?:居留|外來人口)[證证]統一[證证][號号]|TWID|Taiwan[ \t]+ID(?:[ \t]+Card)?)(?:[ \t]*(?:号码|號碼|号|號|number|no\.?|(?:统一|統一)[证證][号號]))?[ \t]*(?:[:：=][ \t]*|[为為是][ \t]*[:：]?[ \t]*|is[ \t]*[:：]?[ \t]*)?["'“「]?([A-Za-z][0-9]{9})`)
	twidBareRe       = regexp.MustCompile(`(?i)[A-Z][0-9]{9}`)

	usccContextRe = regexp.MustCompile(`(?i)(?:统一社会信用代码|統一社會信用代碼|社会信用代码|社會信用代碼|信用代码|信用代碼|USCC|Unified Social Credit(?: Code)?)`)
	idContextRe   = regexp.MustCompile(`(?i)(?:居民身份证|居民身分證|公民身份号码|公民身份號碼|身份号码|身份號碼|身份证号|身分證號|身份证|身分證|Resident ID(?: Card)?|Identity Card|ID Card|ID Number)`)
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
		"71": true, "81": true, "82": true, "83": true,
	}
)

// Scan returns non-overlapping spans in text.
func (d *Detector) Scan(text string) []Span {
	if text == "" {
		return nil
	}
	var found []Span
	found = append(found, scanUSCC(text, d.labels.USCC)...)
	found = append(found, scanVIN(text, d.labels.VIN)...)
	found = append(found, scanIDCards(text, time.Now().UTC(), d.labels.IDCard)...)
	found = append(found, scanIMEI(text, d.labels.IMEI)...)
	found = append(found, scanICCID(text, d.labels.ICCID)...)
	found = append(found, scanOTP(text, d.labels.OTP)...)
	found = append(found, scanCVV(text, d.labels.CVV)...)
	found = append(found, scanWeChat(text, d.labels.WeChat)...)
	found = append(found, scanQQ(text, d.labels.QQ)...)
	found = append(found, scanTravelDocuments(text, d.labels.TravelDocument)...)
	found = append(found, scanHKIDs(text, d.labels.HKID)...)
	found = append(found, scanTaiwanIDs(text, d.labels.TWID)...)
	found = append(found, scanLandlines(text, d.labels.Landline)...)
	found = append(found, scanUnicodeEmails(text, d.labels.Email)...)
	found = append(found, scanPlates(text, d.labels.Plate)...)
	found = append(found, scanAPIKeys(text, d.labels.APIKey)...)
	found = append(found, scanCrypto(text, d.labels.CryptoAddress, d.labels.CryptoKey, d.labels.CryptoSeed)...)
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

func scanUSCC(text, label string) []Span {
	var out []Span
	for _, loc := range usccRe.FindAllStringIndex(text, -1) {
		if !asciiBounded(text, loc[0], loc[1]) || !validUSCC(text[loc[0]:loc[1]]) {
			continue
		}
		score := 0.995
		switch identifierContextBefore(text, loc[0]) {
		case contextUSCC:
			score = 0.998
		case contextIDCard:
			score = 0.993
		}
		out = append(out, Span{loc[0], loc[1], label, score})
	}
	return out
}

func scanIDCards(text string, now time.Time, label string) []Span {
	var out []Span
	for _, loc := range id18Re.FindAllStringIndex(text, -1) {
		if !asciiBounded(text, loc[0], loc[1]) || !validID18(text[loc[0]:loc[1]], now) {
			continue
		}
		score := 0.997
		switch identifierContextBefore(text, loc[0]) {
		case contextIDCard:
			score = 0.999
		case contextUSCC:
			score = 0.994
		}
		out = append(out, Span{loc[0], loc[1], label, score})
	}
	for _, loc := range id15Re.FindAllStringIndex(text, -1) {
		if loc[0] > 0 && isASCIIDigit(text[loc[0]-1]) || loc[1] < len(text) && isASCIIDigit(text[loc[1]]) {
			continue
		}
		if !asciiBounded(text, loc[0], loc[1]) || !validID15(text[loc[0]:loc[1]], now) {
			continue
		}
		out = append(out, Span{loc[0], loc[1], label, 0.985})
	}
	return out
}

func scanPlates(text, label string) []Span {
	var out []Span
	for _, loc := range plateRe.FindAllStringIndex(text, -1) {
		if !asciiBounded(text, loc[0], loc[1]) || !validPlate(text[loc[0]:loc[1]]) {
			continue
		}
		out = append(out, Span{loc[0], loc[1], label, 0.97})
	}
	return out
}

func scanVIN(text, label string) []Span {
	var out []Span
	var positiveCtx, negatedCtx [][]int
	ctxReady := false
	for _, loc := range vinRe.FindAllStringIndex(text, -1) {
		if !asciiBounded(text, loc[0], loc[1]) {
			continue
		}
		value := strings.ToUpper(text[loc[0]:loc[1]])
		if !validVINChars(value) || !hasDigitAndLetter(value) {
			continue
		}
		if !ctxReady {
			for _, ctx := range vinCtxRe.FindAllStringIndex(text, -1) {
				if negatedKeyword(text, ctx[0]) {
					negatedCtx = append(negatedCtx, ctx)
				} else {
					positiveCtx = append(positiveCtx, ctx)
				}
			}
			ctxReady = true
		}
		positive := hasKeywordNear(positiveCtx, loc[0], loc[1], 64, 24)
		negative := hasKeywordNear(negatedCtx, loc[0], loc[1], 64, 24)
		if validVIN(value) {
			if negative && !positive {
				continue
			}
			out = append(out, Span{loc[0], loc[1], label, 0.985})
			continue
		}
		if positive {
			out = append(out, Span{loc[0], loc[1], label, 0.94})
		}
	}
	return out
}

func scanIMEI(text, label string) []Span {
	var out []Span
	for _, m := range imeiRe.FindAllStringSubmatchIndex(text, -1) {
		start, end := m[2], m[3]
		if !keywordBounded(text, m[0], end) || negatedKeyword(text, m[0]) {
			continue
		}
		if !validIMEI(text[start:end]) {
			continue
		}
		out = append(out, Span{start, end, label, 0.99})
	}
	return out
}

func scanICCID(text, label string) []Span {
	var out []Span
	for _, m := range iccidRe.FindAllStringSubmatchIndex(text, -1) {
		start, end := m[2], m[3]
		if !keywordBounded(text, m[0], end) || negatedKeyword(text, m[0]) {
			continue
		}
		if !validICCID(text[start:end]) {
			continue
		}
		out = append(out, Span{start, end, label, 0.96})
	}
	for _, loc := range iccidBareRe.FindAllStringIndex(text, -1) {
		if !asciiBounded(text, loc[0], loc[1]) || !valueBoundary(text, loc[1]) {
			continue
		}
		value := text[loc[0]:loc[1]]
		if !strings.HasPrefix(value, "8986") || !validICCID(value) {
			continue
		}
		out = append(out, Span{loc[0], loc[1], label, 0.93})
	}
	return out
}

func scanOTP(text, label string) []Span {
	var out []Span
	for _, m := range otpRe.FindAllStringSubmatchIndex(text, -1) {
		keyword := text[m[2]:m[3]]
		start, end := m[6], m[7]
		if !keywordBounded(text, m[0], end) || negatedKeyword(text, m[0]) {
			continue
		}
		if isASCIIKeyword(keyword) && start == m[3] {
			continue
		}
		out = append(out, Span{start, end, label, 0.9})
	}
	for _, m := range otpHyphenRe.FindAllStringSubmatchIndex(text, -1) {
		keyword := text[m[2]:m[3]]
		start, end := m[4], m[7]
		if !keywordBounded(text, m[0], end) || negatedKeyword(text, m[0]) {
			continue
		}
		if isASCIIKeyword(keyword) && start == m[3] {
			continue
		}
		out = append(out, Span{start, end, label, 0.9})
	}
	for _, m := range otpFirstRe.FindAllStringSubmatchIndex(text, -1) {
		start, end := m[2], m[3]
		if !valueStartBoundary(text, start) || !valueBoundary(text, end) {
			continue
		}
		out = append(out, Span{start, end, label, 0.9})
	}
	return out
}

func scanCVV(text, label string) []Span {
	var out []Span
	for _, m := range cvvRe.FindAllStringSubmatchIndex(text, -1) {
		keyword := text[m[2]:m[3]]
		start, end := m[6], m[7]
		if !keywordBounded(text, m[0], end) || negatedKeyword(text, m[0]) {
			continue
		}
		if isASCIIKeyword(keyword) && start == m[3] {
			continue
		}
		out = append(out, Span{start, end, label, 0.92})
	}
	return out
}

func scanWeChat(text, label string) []Span {
	var out []Span
	for _, loc := range wxidRe.FindAllStringIndex(text, -1) {
		if !asciiBounded(text, loc[0], loc[1]) {
			continue
		}
		value := strings.TrimRight(text[loc[0]:loc[1]], "-")
		if len(value) < len("wxid_")+5 || len(value) > len("wxid_")+24 {
			continue
		}
		out = append(out, Span{loc[0], loc[0] + len(value), label, 0.96})
	}
	for _, loc := range wechatKeywordRe.FindAllStringIndex(text, -1) {
		start, end := loc[0], loc[1]
		if !labelStartBounded(text, start) || negatedKeyword(text, start) {
			continue
		}
		keyword := strings.ToLower(text[start:end])
		if text[end-1] < utf8.RuneSelf && end < len(text) && isASCIIWord(text[end]) {
			continue
		}
		cursor := skipHorizontalSpace(text, end)
		explicit := false
		strong := isStrongWeChatKeyword(keyword)
		if next, ok := skipWeChatLabelSuffix(text, cursor); ok {
			cursor = skipHorizontalSpace(text, next)
			strong = true
		}
		if next, ok := consumeLabelConnector(text, cursor); ok {
			cursor, explicit = next, true
		} else if next, ok := skipWeChatDescriptor(text, cursor); ok {
			cursor = next
			strong = true
			if consumed, ok := consumeLabelConnector(text, cursor); ok {
				cursor, explicit = consumed, true
			}
		}
		cursor = skipOpeningQuote(text, skipHorizontalSpace(text, cursor))
		if cursor >= len(text) || !isASCIILetter(text[cursor]) {
			continue
		}
		valueStart := cursor
		for cursor < len(text) && isTokenByte(text[cursor]) {
			cursor++
		}
		value := text[valueStart:cursor]
		if !validWeChatID(value) {
			continue
		}
		if !explicit {
			if isASCIIKeyword(keyword) && !strong {
				continue
			}
			if !strong && !strings.ContainsAny(value, "0123456789_-") {
				continue
			}
			if wechatLooksLikeLabelWord(value) {
				continue
			}
		}
		out = append(out, Span{valueStart, cursor, label, 0.92})
	}
	return out
}

func scanQQ(text, label string) []Span {
	var out []Span
	for _, loc := range qqKeywordRe.FindAllStringIndex(text, -1) {
		start, end := loc[0], loc[1]
		if !labelStartBounded(text, start) || negatedKeyword(text, start) {
			continue
		}
		if end < len(text) && isASCIILetter(text[end]) {
			continue
		}
		cursor := skipHorizontalSpace(text, end)
		explicit := false
		if next, ok := consumeLabelConnector(text, cursor); ok {
			cursor, explicit = next, true
		}
		cursor = skipOpeningQuote(text, skipHorizontalSpace(text, cursor))
		if cursor >= len(text) || !isASCIIDigit(text[cursor]) {
			continue
		}
		valueStart := cursor
		for cursor < len(text) && isASCIIDigit(text[cursor]) {
			cursor++
		}
		value := text[valueStart:cursor]
		if value[0] == '0' || len(value) < 5 || len(value) > 11 || !valueBoundary(text, cursor) {
			continue
		}
		keyword := strings.ToLower(text[start:end])
		if keyword == "qq" && !explicit && len(value) == 5 {
			continue
		}
		out = append(out, Span{valueStart, cursor, label, 0.93})
	}
	return out
}

func scanTravelDocuments(text, label string) []Span {
	var out []Span
	for _, m := range travelHomeRe.FindAllStringSubmatchIndex(text, -1) {
		start, end := m[2], m[3]
		if !keywordBounded(text, m[0], end) || negatedKeyword(text, m[0]) {
			continue
		}
		if !validHomePermit(text[start:end]) {
			continue
		}
		out = append(out, Span{start, end, label, 0.94})
	}
	for _, m := range travelTaiwanRe.FindAllStringSubmatchIndex(text, -1) {
		start, end := m[2], m[3]
		if !keywordBounded(text, m[0], end) || negatedKeyword(text, m[0]) {
			continue
		}
		if !isAllDigits(text[start:end]) {
			continue
		}
		out = append(out, Span{start, end, label, 0.94})
	}
	for _, m := range travelMainlandRe.FindAllStringSubmatchIndex(text, -1) {
		start, end := m[2], m[3]
		if !keywordBounded(text, m[0], end) || negatedKeyword(text, m[0]) {
			continue
		}
		if !validMainlandTravel(text[start:end]) {
			continue
		}
		out = append(out, Span{start, end, label, 0.94})
	}
	return out
}

func scanHKIDs(text, label string) []Span {
	var out []Span
	claimed := map[int]bool{}
	for _, m := range hkidLabeledRe.FindAllStringSubmatchIndex(text, -1) {
		start, end := m[2], m[3]
		claimed[start] = true
		if !keywordBounded(text, m[0], end) || negatedKeyword(text, m[0]) {
			continue
		}
		if !validHKID(text[start:end]) {
			continue
		}
		out = append(out, Span{start, end, label, 0.98})
	}
	for _, loc := range hkidBareRe.FindAllStringIndex(text, -1) {
		if claimed[loc[0]] || !asciiBounded(text, loc[0], loc[1]) || negatedKeyword(text, loc[0]) {
			continue
		}
		if !validHKID(text[loc[0]:loc[1]]) {
			continue
		}
		out = append(out, Span{loc[0], loc[1], label, 0.96})
	}
	return out
}

func scanTaiwanIDs(text, label string) []Span {
	var out []Span
	claimed := map[int]bool{}
	for _, m := range twidLabeledRe.FindAllStringSubmatchIndex(text, -1) {
		start, end := m[2], m[3]
		claimed[start] = true
		if !keywordBounded(text, m[0], end) || negatedKeyword(text, m[0]) {
			continue
		}
		if !validTWID(text[start:end]) {
			continue
		}
		out = append(out, Span{start, end, label, 0.98})
	}
	for _, loc := range twidBareRe.FindAllStringIndex(text, -1) {
		if claimed[loc[0]] || !asciiBounded(text, loc[0], loc[1]) || negatedKeyword(text, loc[0]) {
			continue
		}
		if !validTWID(text[loc[0]:loc[1]]) {
			continue
		}
		out = append(out, Span{loc[0], loc[1], label, 0.91})
	}
	return out
}

func isStrongWeChatKeyword(keyword string) bool {
	return strings.HasPrefix(keyword, "微信号") ||
		strings.HasPrefix(keyword, "微信號") ||
		strings.Contains(keyword, "id") ||
		strings.Contains(keyword, "号") ||
		strings.Contains(keyword, "號")
}

func skipWeChatDescriptor(text string, pos int) (int, bool) {
	for _, word := range []string{"number", "num", "no", "account", "username", "name", "id"} {
		if pos+len(word) > len(text) || !strings.EqualFold(text[pos:pos+len(word)], word) {
			continue
		}
		next := pos + len(word)
		if word == "no" && next < len(text) && text[next] == '.' {
			next++
		}
		if next < len(text) && isASCIIWord(text[next]) {
			continue
		}
		after := skipHorizontalSpace(text, next)
		if after == next && !hasLabelConnector(text, next) {
			continue
		}
		return after, true
	}
	return pos, false
}

func skipWeChatLabelSuffix(text string, pos int) (int, bool) {
	if pos >= len(text) {
		return pos, false
	}
	for _, suffix := range []string{"号码", "號碼", "账号", "帳號", "帐号", "碼", "码", "号", "號"} {
		if strings.HasPrefix(text[pos:], suffix) {
			return pos + len(suffix), true
		}
	}
	return pos, false
}

func wechatLooksLikeLabelWord(value string) bool {
	base := strings.ToLower(strings.TrimRightFunc(value, func(r rune) bool {
		return r >= '0' && r <= '9' || r == '_' || r == '-'
	}))
	switch base {
	case "wechat", "weixin", "wechatid", "id", "number", "num", "no", "name", "account",
		"username", "user", "store", "release", "config", "android", "ios", "version",
		"download", "support", "service", "official", "app", "web", "group", "public",
		"platform", "team", "center", "code", "login", "pay", "invalid", "search",
		"channel", "profile", "contact":
		return true
	}
	return false
}

func scanLandlines(text, label string) []Span {
	var out []Span
	for _, loc := range landlineRe.FindAllStringIndex(text, -1) {
		if !asciiBounded(text, loc[0], loc[1]) || !validLandline(text[loc[0]:loc[1]]) {
			continue
		}
		out = append(out, Span{loc[0], loc[1], label, 0.94})
	}
	return out
}

// scanUnicodeEmails handles the gap Magpie's ASCII email rule leaves. It
// only emits an email whose local part has a non-ASCII rune; ASCII mail is
// already handled by Magpie's own rules.
func scanUnicodeEmails(text, label string) []Span {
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
		for end > at+1 && text[end-1] == '.' {
			end--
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
		out = append(out, Span{start, end, label, 0.88})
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
		if in[i].End != in[j].End {
			return in[i].End > in[j].End
		}
		if in[i].Score != in[j].Score {
			return in[i].Score > in[j].Score
		}
		return false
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
	value = strings.ToUpper(value)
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
	if len(value) != 18 || !provinces[value[:2]] || value[14:17] == "000" || !validBirth(value[6:14], 1880, now) {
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
	if len(value) != 15 || !provinces[value[:2]] || value[12:15] == "000" {
		return false
	}
	for i := range value {
		if value[i] < '0' || value[i] > '9' {
			return false
		}
	}
	return validBirth("19"+value[6:12], 1900, now)
}

func validBirth(ymd string, minYear int, now time.Time) bool {
	if len(ymd) != 8 {
		return false
	}
	year := number(ymd[:4])
	month := number(ymd[4:6])
	day := number(ymd[6:8])
	if year < minYear || year > now.Year() || month < 1 || month > 12 || day < 1 {
		return false
	}
	date := time.Date(year, time.Month(month), day, 0, 0, 0, 0, time.UTC)
	return date.Year() == year && date.Month() == time.Month(month) && date.Day() == day && !date.After(now)
}

func validPlate(value string) bool {
	runes := []rune(strings.Map(func(r rune) rune {
		if r == '·' || r == '•' || r == '・' || r == '-' || r == ' ' {
			return -1
		}
		return r
	}, value))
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
	country := false
	if strings.HasPrefix(s, "0086") {
		s = s[4:]
		country = true
	} else if strings.HasPrefix(s, "86") && len(s) > 10 {
		s = s[2:]
		country = true
	}
	if country && !strings.HasPrefix(s, "0") {
		s = "0" + s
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

func validVINChars(value string) bool {
	if len(value) != 17 {
		return false
	}
	for i := 0; i < len(value); i++ {
		if _, ok := vinValues[value[i]]; !ok {
			return false
		}
	}
	return true
}

var (
	vinValues = map[byte]int{
		'0': 0, '1': 1, '2': 2, '3': 3, '4': 4, '5': 5, '6': 6, '7': 7, '8': 8, '9': 9,
		'A': 1, 'B': 2, 'C': 3, 'D': 4, 'E': 5, 'F': 6, 'G': 7, 'H': 8,
		'J': 1, 'K': 2, 'L': 3, 'M': 4, 'N': 5, 'P': 7, 'R': 9,
		'S': 2, 'T': 3, 'U': 4, 'V': 5, 'W': 6, 'X': 7, 'Y': 8, 'Z': 9,
	}
	vinWeights = [...]int{8, 7, 6, 5, 4, 3, 2, 10, 0, 9, 8, 7, 6, 5, 4, 3, 2}
)

func validVIN(value string) bool {
	value = strings.ToUpper(value)
	if !validVINChars(value) {
		return false
	}
	sum := 0
	for i := 0; i < len(value); i++ {
		sum += int(vinValues[value[i]]) * vinWeights[i]
	}
	rem := sum % 11
	want := byte('0' + rem)
	if rem == 10 {
		want = 'X'
	}
	return value[8] == want
}

func hasDigitAndLetter(value string) bool {
	digit, letter := false, false
	for i := 0; i < len(value); i++ {
		switch c := value[i]; {
		case c >= '0' && c <= '9':
			digit = true
		case c >= 'A' && c <= 'Z':
			letter = true
		}
	}
	return digit && letter
}

func validLuhn(value string) bool {
	sum := 0
	double := false
	for i := len(value) - 1; i >= 0; i-- {
		n := int(value[i] - '0')
		if n < 0 || n > 9 {
			return false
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
	return sum%10 == 0
}

func validIMEI(value string) bool {
	return len(value) == 15 && strings.Trim(value, "0") != "" && validLuhn(value)
}

func validICCID(value string) bool {
	if len(value) != 19 && len(value) != 20 {
		return false
	}
	if !strings.HasPrefix(value, "89") || !isAllDigits(value) {
		return false
	}
	return validLuhn(value)
}

func validHomePermit(value string) bool {
	value = strings.ToUpper(value)
	if len(value) != 9 && len(value) != 11 {
		return false
	}
	if value[0] != 'H' && value[0] != 'M' {
		return false
	}
	return isAllDigits(value[1:])
}

func validMainlandTravel(value string) bool {
	value = strings.ToUpper(value)
	if len(value) != 9 {
		return false
	}
	switch value[0] {
	case 'C':
		if isASCIIDigit(value[1]) {
			return isAllDigits(value[1:])
		}
		return value[1] >= 'A' && value[1] <= 'Z' && value[1] != 'I' && value[1] != 'O' && isAllDigits(value[2:])
	case 'L', 'T', 'W':
		return isAllDigits(value[1:])
	}
	return false
}

var hkidWeights = [...]int{9, 8, 7, 6, 5, 4, 3, 2, 1}

func validHKID(value string) bool {
	runes := []rune(strings.ToUpper(value))
	if len(runes) >= 3 && (runes[len(runes)-3] == '(' || runes[len(runes)-3] == '（') {
		open, close := runes[len(runes)-3], runes[len(runes)-1]
		if open == '(' && close != ')' || open == '（' && close != '）' {
			return false
		}
		runes = append(runes[:len(runes)-3], runes[len(runes)-2:len(runes)-1]...)
	}
	if len(runes) != 8 && len(runes) != 9 {
		return false
	}
	for _, r := range runes {
		if r == '(' || r == ')' || r == '（' || r == '）' {
			return false
		}
	}
	letters := len(runes) - 7
	for i := 0; i < letters; i++ {
		if runes[i] < 'A' || runes[i] > 'Z' {
			return false
		}
	}
	values := make([]int, 9)
	if letters == 1 {
		values[0] = 36
		values[1] = int(runes[0]-'A') + 10
	} else {
		values[0] = int(runes[0]-'A') + 10
		values[1] = int(runes[1]-'A') + 10
	}
	for i := 0; i < 6; i++ {
		r := runes[letters+i]
		if r < '0' || r > '9' {
			return false
		}
		values[2+i] = int(r - '0')
	}
	check := runes[len(runes)-1]
	switch {
	case check >= '0' && check <= '9':
		values[8] = int(check - '0')
	case check == 'A':
		values[8] = 10
	default:
		return false
	}
	sum := 0
	for i, value := range values {
		sum += value * hkidWeights[i]
	}
	return sum%11 == 0
}

var twidLetterValues = [...]int{
	10, 11, 12, 13, 14, 15, 16, 17, 34, 18,
	19, 20, 21, 22, 35, 23, 24, 25, 26, 27,
	28, 29, 32, 30, 31, 33,
}

func validTWID(value string) bool {
	value = strings.ToUpper(value)
	if len(value) != 10 || value[0] < 'A' || value[0] > 'Z' || value[1] < '1' || value[1] > '9' {
		return false
	}
	if value[1] != '1' && value[1] != '2' && value[1] != '8' && value[1] != '9' {
		return false
	}
	code := twidLetterValues[value[0]-'A']
	sum := code/10 + (code%10)*9
	const weights = "87654321"
	for i := 0; i < 8; i++ {
		c := value[i+1]
		if c < '0' || c > '9' {
			return false
		}
		sum += int(c-'0') * int(weights[i]-'0')
	}
	check := value[9]
	if check < '0' || check > '9' {
		return false
	}
	return (sum+int(check-'0'))%10 == 0
}

func validWeChatID(value string) bool {
	if len(value) < 6 || len(value) > 20 {
		return false
	}
	switch strings.ToLower(value) {
	case "wechat", "weixin", "wechatid":
		return false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if i == 0 {
			if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z') {
				return false
			}
			continue
		}
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func hasKeywordNear(ranges [][]int, start, end, before, after int) bool {
	if len(ranges) == 0 {
		return false
	}
	i := sort.Search(len(ranges), func(i int) bool {
		return ranges[i][1] >= start-before
	})
	for ; i < len(ranges) && ranges[i][0] <= end+after; i++ {
		ks, ke := ranges[i][0], ranges[i][1]
		if ke <= start {
			if start-ke <= before {
				return true
			}
			continue
		}
		if ks >= end {
			if ks-end <= after {
				return true
			}
			continue
		}
		return true
	}
	return false
}

func keywordBounded(text string, fullStart, valueEnd int) bool {
	if !labelStartBounded(text, fullStart) {
		return false
	}
	return valueBoundary(text, valueEnd)
}

func labelStartBounded(text string, start int) bool {
	if start <= 0 || start >= len(text) || !isASCIIWord(text[start]) {
		return true
	}
	return !isASCIIWord(text[start-1])
}

func valueBoundary(text string, end int) bool {
	if end < len(text) && isASCIIWord(text[end]) {
		return false
	}
	if end+1 < len(text) && isDigitSeparator(text[end]) && isASCIIDigit(text[end+1]) {
		return false
	}
	return true
}

func valueStartBoundary(text string, start int) bool {
	if start > 0 && isASCIIWord(text[start-1]) {
		return false
	}
	if start > 1 && isDigitSeparator(text[start-1]) && isASCIIDigit(text[start-2]) {
		return false
	}
	return true
}

func isDigitSeparator(c byte) bool {
	return c == '-' || c == '_' || c == '.' || c == '/'
}

func negatedKeyword(text string, start int) bool {
	if start <= 0 {
		return false
	}
	lo := start - 24
	if lo < 0 {
		lo = 0
	}
	for lo < start && !utf8.RuneStart(text[lo]) {
		lo++
	}
	prefix := strings.TrimRightFunc(text[lo:start], unicode.IsSpace)
	for _, suffix := range []string{"不是", "并非", "並非", "非"} {
		if strings.HasSuffix(prefix, suffix) {
			return true
		}
	}
	lower := strings.ToLower(prefix)
	for _, suffix := range []string{"not", "no", "isn't", "is not", "isnt"} {
		if !strings.HasSuffix(lower, suffix) {
			continue
		}
		i := len(lower) - len(suffix)
		if i == 0 || !isASCIIWord(lower[i-1]) {
			return true
		}
	}
	return false
}

type identifierContext int

const (
	contextNone identifierContext = iota
	contextUSCC
	contextIDCard
)

// identifierContextBefore distinguishes an explicitly labelled USCC from a
// resident ID when an 18-character value satisfies both checksums.
func identifierContextBefore(text string, start int) identifierContext {
	const window = 64
	lo := start - window
	if lo < 0 {
		lo = 0
	}
	if i := strings.LastIndexAny(text[lo:start], "\r\n;；。|"); i >= 0 {
		lo += i + 1
	}
	for lo < start && !utf8.RuneStart(text[lo]) {
		lo++
	}
	prefix := text[lo:start]
	usccEnd := lastContextEnd(text, lo, prefix, usccContextRe)
	idEnd := lastContextEnd(text, lo, prefix, idContextRe)
	switch {
	case usccEnd > idEnd:
		return contextUSCC
	case idEnd > usccEnd:
		return contextIDCard
	default:
		return contextNone
	}
}

func lastContextEnd(full string, lo int, prefix string, re *regexp.Regexp) int {
	best := -1
	for _, loc := range re.FindAllStringIndex(prefix, -1) {
		if negatedKeyword(full, lo+loc[0]) {
			continue
		}
		if end := lo + loc[1]; end > best {
			best = end
		}
	}
	return best
}

func skipHorizontalSpace(text string, pos int) int {
	for pos < len(text) && (text[pos] == ' ' || text[pos] == '\t') {
		pos++
	}
	return pos
}

func consumeLabelConnector(text string, pos int) (int, bool) {
	pos = skipHorizontalSpace(text, pos)
	if pos >= len(text) {
		return pos, false
	}
	switch {
	case text[pos] == ':' || text[pos] == '=':
		return skipHorizontalSpace(text, pos+1), true
	case strings.HasPrefix(text[pos:], "："):
		_, size := utf8.DecodeRuneInString(text[pos:])
		return skipHorizontalSpace(text, pos+size), true
	case strings.HasPrefix(text[pos:], "是"), strings.HasPrefix(text[pos:], "为"), strings.HasPrefix(text[pos:], "為"):
		_, size := utf8.DecodeRuneInString(text[pos:])
		return skipHorizontalSpace(text, pos+size), true
	}
	if pos+2 <= len(text) && strings.EqualFold(text[pos:pos+2], "is") &&
		(pos+2 == len(text) || !isASCIIWord(text[pos+2])) {
		return skipHorizontalSpace(text, pos+2), true
	}
	return pos, false
}

func hasLabelConnector(text string, pos int) bool {
	_, ok := consumeLabelConnector(text, pos)
	return ok
}

func skipOpeningQuote(text string, pos int) int {
	if pos >= len(text) {
		return pos
	}
	r, size := utf8.DecodeRuneInString(text[pos:])
	if r == '"' || r == '\'' || r == '“' || r == '「' {
		return pos + size
	}
	return pos
}

func isASCIIKeyword(value string) bool {
	return value != "" && value[0] < utf8.RuneSelf
}

func isASCIILetter(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func isTokenByte(c byte) bool {
	return isASCIIWord(c) || c == '-'
}

func isAllDigits(value string) bool {
	if value == "" {
		return false
	}
	for i := 0; i < len(value); i++ {
		if !isASCIIDigit(value[i]) {
			return false
		}
	}
	return true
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
