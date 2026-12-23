package detector

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"math/big"
	"regexp"
	"strconv"
	"strings"
)

var (
	evmAddressRe        = regexp.MustCompile(`0x[0-9a-fA-F]{40}`)
	evmObjectAddressRe  = regexp.MustCompile(`0x[0-9a-fA-F]{64}`)
	base58TokenRe       = regexp.MustCompile(`[1-9A-HJ-NP-Za-km-z]{26,120}`)
	bech32TokenRe       = regexp.MustCompile(`(?i)\b[a-z][a-z0-9_-]{1,19}1[023456789ac-hj-np-z]{6,120}\b`)
	algorandRe          = regexp.MustCompile(`\b[A-Z2-7]{58}\b`)
	stellarPublicRe     = regexp.MustCompile(`\bG[A-Z2-7]{55}\b`)
	stellarSecretRe     = regexp.MustCompile(`\bS[A-Z2-7]{55}\b`)
	tonAddressRe        = regexp.MustCompile(`\b[EU]Q[A-Za-z0-9_-]{46}\b`)
	hexSecretRe         = regexp.MustCompile(`(?is)(?:private[ \t_-]*(?:key|keys)|secret[ \t_-]*key|secretkey|priv(?:ate)?[ \t_-]*key|signing[ \t_-]*key|wallet[ \t_-]*secret|私钥|私鑰|密钥|密鑰|签名密钥|簽名密鑰|钱包密钥|錢包密鑰)[ \t]*(?:is|=|:|：|为|是)?[ \t]*["'“「]?(0x)?([0-9a-f]{64})(?:["'”」]|$|[\s,;，。；])`)
	mnemonicRe          = regexp.MustCompile(`(?im)(?:mnemonic|seed[ \t_-]*(?:phrase|words?)?|recovery[ \t_-]*phrase|助记词|助記詞|恢复短语|恢復短語)[ \t]*(?:is|=|:|：|为|是)?[ \t]*["'“「]?([a-z]{2,12}(?:[ \t]+[a-z]{2,12}){11,23})(?:["'”」]|$|[\r\n,.;!?，。；！？])`)
	solanaKeypairRe     = regexp.MustCompile(`\[(?:[ \t]*[0-9]{1,3}[ \t]*,[ \t]*){63}[ \t]*[0-9]{1,3}[ \t]*\]`)
	cryptoContextRe     = regexp.MustCompile(`(?i)(?:wallet|address|account|public[ \t_-]*key|contract|deposit|withdraw|recipient|solana|ethereum|evm|binance|polygon|arbitrum|optimism|avalanche|fantom|cronos|linea|opbnb|scroll|zksync|aptos|sui|ton|tron|ripple|cosmos|cosmos[ \t_-]*sdk|bitcoin|litecoin|dogecoin|cardano|tezos|algorand|stellar|monero|zcash|polkadot|kusama|地址|钱包|账户|公钥|合约|收款|转账|提币|充值)`)
	privateKeyContextRe = regexp.MustCompile(`(?i)(?:private[ \t_-]*(?:key|keys)|secret[ \t_-]*key|secretkey|priv(?:ate)?[ \t_-]*key|signing[ \t_-]*key|wallet[ \t_-]*secret|私钥|私鑰|密钥|密鑰|签名密钥|簽名密鑰|钱包密钥|錢包密鑰)`)
)

var bech32HRPs = map[string]bool{
	"bc": true, "tb": true, "ltc": true, "tltc": true, "doge": true, "tdoge": true,
	"addr": true, "addr_test": true, "stake": true, "stake_test": true,
	"cosmos": true, "cosmosvaloper": true, "cosmosvalcons": true,
	"osmo": true, "juno": true, "celestia": true, "neutron": true, "injective": true,
	"sei": true, "terra": true, "evmos": true, "kujira": true, "akash": true,
	"stargaze": true, "secret": true, "umee": true, "axelar": true, "dydx": true,
	"nibi": true, "stride": true, "noble": true, "migaloo": true, "dym": true,
	"zeta": true, "init": true, "comdex": true, "thor": true, "maya": true,
}

var bech32PrivateHRPs = map[string]bool{
	"xprv": true, "acct_xsk": true, "root_xsk": true, "addr_xsk": true, "stake_xsk": true,
}

var base58CheckVersion = map[byte]bool{
	0x00: true, 0x05: true, 0x6f: true, 0xc4: true, // Bitcoin
	0x30: true, 0x32: true, 0x13: true, // Litecoin
	0x1e: true, 0x16: true, 0x71: true, 0x90: true, // Dogecoin
	0x41: true, // Tron
}

var base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
var xrpAlphabet = "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz"

func scanCrypto(text string, addressLabel, privateKeyLabel, seedLabel string) []Span {
	var out []Span
	out = append(out, scanCryptoPrivateKeys(text, privateKeyLabel, seedLabel)...)
	out = append(out, scanCryptoAddresses(text, addressLabel)...)
	return out
}

func scanCryptoPrivateKeys(text, privateKeyLabel, seedLabel string) []Span {
	var out []Span
	if privateKeyLabel != "" {
		for _, m := range hexSecretRe.FindAllStringSubmatchIndex(text, -1) {
			start, end := m[4], m[5]
			if m[2] >= 0 {
				start = m[2]
			}
			if !keywordBounded(text, m[0], end) || negatedKeyword(text, m[0]) {
				continue
			}
			out = append(out, Span{start, end, privateKeyLabel, 0.999})
		}
		for _, loc := range base58TokenRe.FindAllStringIndex(text, -1) {
			if !tokenBounded(text, loc[0], loc[1]) {
				continue
			}
			value := text[loc[0]:loc[1]]
			if isWIF(value) || isExtendedPrivateKey(value) ||
				(hasCryptoContext(text, loc[0], loc[1], "solana", "secretkey", "privatekey", "keypair", "私钥", "私鑰") && validBase58Length(value, 64)) {
				out = append(out, Span{loc[0], loc[1], privateKeyLabel, 0.998})
			}
		}
		for _, loc := range bech32TokenRe.FindAllStringIndex(text, -1) {
			hrp, _, ok := decodeBech32(text[loc[0]:loc[1]])
			if ok && bech32PrivateHRPs[hrp] && tokenBounded(text, loc[0], loc[1]) {
				out = append(out, Span{loc[0], loc[1], privateKeyLabel, 0.995})
			}
		}
		for _, m := range solanaKeypairRe.FindAllStringIndex(text, -1) {
			if !hasCryptoContext(text, m[0], m[1], "solana", "keypair", "secretkey", "privatekey", "私钥", "私鑰") {
				continue
			}
			if validSolanaKeypair(text[m[0]:m[1]]) {
				out = append(out, Span{m[0], m[1], privateKeyLabel, 0.995})
			}
		}
		for _, loc := range stellarSecretRe.FindAllStringIndex(text, -1) {
			if tokenBounded(text, loc[0], loc[1]) && validStellarStrKey(text[loc[0]:loc[1]], 0x90) {
				out = append(out, Span{loc[0], loc[1], privateKeyLabel, 0.995})
			}
		}
	}
	if seedLabel != "" {
		for _, m := range mnemonicRe.FindAllStringSubmatchIndex(text, -1) {
			start, end := m[2], m[3]
			words := strings.Fields(text[start:end])
			if !validMnemonicWordCount(len(words)) || negatedKeyword(text, m[0]) {
				continue
			}
			out = append(out, Span{start, end, seedLabel, 0.997})
		}
	}
	return out
}

func scanCryptoAddresses(text, label string) []Span {
	if label == "" {
		return nil
	}
	var out []Span
	for _, loc := range bech32TokenRe.FindAllStringIndex(text, -1) {
		if !tokenBounded(text, loc[0], loc[1]) || !validKnownBech32(text[loc[0]:loc[1]]) {
			continue
		}
		out = append(out, Span{loc[0], loc[1], label, 0.995})
	}
	for _, loc := range algorandRe.FindAllStringIndex(text, -1) {
		if tokenBounded(text, loc[0], loc[1]) && validAlgorand(text[loc[0]:loc[1]]) {
			out = append(out, Span{loc[0], loc[1], label, 0.99})
		}
	}
	for _, loc := range stellarPublicRe.FindAllStringIndex(text, -1) {
		if tokenBounded(text, loc[0], loc[1]) && validStellarStrKey(text[loc[0]:loc[1]], 0x30) {
			out = append(out, Span{loc[0], loc[1], label, 0.985})
		}
	}
	for _, loc := range tonAddressRe.FindAllStringIndex(text, -1) {
		if tokenBounded(text, loc[0], loc[1]) && validTONAddress(text[loc[0]:loc[1]]) && hasCryptoContext(text, loc[0], loc[1], "ton", "the open network", "wallet", "address", "钱包", "地址") {
			out = append(out, Span{loc[0], loc[1], label, 0.96})
		}
	}
	for _, loc := range evmAddressRe.FindAllStringIndex(text, -1) {
		if !tokenBounded(text, loc[0], loc[1]) || !hasCryptoContext(text, loc[0], loc[1], "wallet", "address", "account", "contract", "ethereum", "eth", "evm", "bnb", "bsc", "binance", "polygon", "matic", "arbitrum", "optimism", "base", "avalanche", "avax", "fantom", "cronos", "linea", "opbnb", "scroll", "zksync", "aptos", "sui", "near", "地址", "钱包", "账户", "合约") {
			continue
		}
		out = append(out, Span{loc[0], loc[1], label, 0.96})
	}
	for _, loc := range evmObjectAddressRe.FindAllStringIndex(text, -1) {
		if !tokenBounded(text, loc[0], loc[1]) || isPrivateKeyContext(text, loc[0]) || !hasCryptoContext(text, loc[0], loc[1], "aptos", "sui", "near", "object", "address", "wallet", "地址", "钱包") {
			continue
		}
		out = append(out, Span{loc[0], loc[1], label, 0.95})
	}
	for _, loc := range base58TokenRe.FindAllStringIndex(text, -1) {
		value := text[loc[0]:loc[1]]
		if !tokenBounded(text, loc[0], loc[1]) {
			continue
		}
		switch {
		case isBase58CheckAddress(value), isXRPAddress(value), isTezosAddress(value):
			out = append(out, Span{loc[0], loc[1], label, 0.985})
		case len(value) >= 32 && len(value) <= 44 && hasCryptoContext(text, loc[0], loc[1], "solana", "sol", "public key", "wallet", "address", "钱包", "地址") && validBase58Length(value, 32):
			out = append(out, Span{loc[0], loc[1], label, 0.94})
		case len(value) >= 90 && len(value) <= 110 && hasCryptoContext(text, loc[0], loc[1], "monero", "xmr", "wallet", "address", "钱包", "地址"):
			out = append(out, Span{loc[0], loc[1], label, 0.9})
		}
	}
	return out
}

func hasCryptoContext(text string, start, end int, terms ...string) bool {
	lo := start - 96
	if lo < 0 {
		lo = 0
	}
	hi := end + 96
	if hi > len(text) {
		hi = len(text)
	}
	window := strings.ToLower(text[lo:hi])
	for _, term := range terms {
		if cryptoContextTermPresent(window, strings.ToLower(term)) {
			return true
		}
	}
	return cryptoContextRe.MatchString(window)
}

func isPrivateKeyContext(text string, start int) bool {
	lo := start - 96
	if lo < 0 {
		lo = 0
	}
	return privateKeyContextRe.MatchString(text[lo:start])
}

func cryptoContextTermPresent(window, term string) bool {
	if strings.ContainsAny(term, " \t_-") || len(term) > 4 || strings.ContainsAny(term, "地址钱包账户公钥合约收款转账提币充值") {
		return strings.Contains(window, term)
	}
	for i := 0; i+len(term) <= len(window); i++ {
		if window[i:i+len(term)] != term {
			continue
		}
		leftOK := i == 0 || !isASCIIWord(window[i-1])
		right := i + len(term)
		rightOK := right == len(window) || !isASCIIWord(window[right])
		if leftOK && rightOK {
			return true
		}
	}
	return false
}

func validBase58Length(value string, want int) bool {
	decoded, ok := decodeBase58(value, base58Alphabet)
	return ok && len(decoded) == want
}

func isWIF(value string) bool {
	decoded, ok := decodeBase58Check(value, base58Alphabet)
	if !ok || (len(decoded) != 33 && len(decoded) != 34) {
		return false
	}
	if decoded[0] != 0x80 && decoded[0] != 0xef {
		return false
	}
	return len(decoded) == 33 || decoded[len(decoded)-1] == 0x01
}

func isExtendedPrivateKey(value string) bool {
	decoded, ok := decodeBase58Check(value, base58Alphabet)
	if !ok || len(decoded) != 78 {
		return false
	}
	version := hex.EncodeToString(decoded[:4])
	switch version {
	case "0488ade4", "04358394", "049d7878", "04b2430c", "0295b43f", "02aa7ed3", "044a4e28", "045f18bc":
		return true
	default:
		return false
	}
}

func isBase58CheckAddress(value string) bool {
	decoded, ok := decodeBase58Check(value, base58Alphabet)
	return ok && len(decoded) == 21 && base58CheckVersion[decoded[0]]
}

func isTezosAddress(value string) bool {
	decoded, ok := decodeBase58Check(value, base58Alphabet)
	if !ok {
		return false
	}
	if len(decoded) == 23 && (hasPrefixBytes(decoded, 0x06, 0xa1, 0x9f) || hasPrefixBytes(decoded, 0x06, 0xa1, 0xa1) || hasPrefixBytes(decoded, 0x06, 0xa1, 0xa4)) {
		return true
	}
	return len(decoded) == 22 && hasPrefixBytes(decoded, 0x02, 0x5a, 0x79)
}

func isXRPAddress(value string) bool {
	decoded, ok := decodeBase58Check(value, xrpAlphabet)
	return ok && len(decoded) == 21 && decoded[0] == 0x00
}

func decodeBase58Check(value, alphabet string) ([]byte, bool) {
	decoded, ok := decodeBase58(value, alphabet)
	if !ok || len(decoded) < 5 {
		return nil, false
	}
	payload, checksum := decoded[:len(decoded)-4], decoded[len(decoded)-4:]
	sum := sha256.Sum256(payload)
	sum = sha256.Sum256(sum[:])
	if !equalBytes(checksum, sum[:4]) {
		return nil, false
	}
	return payload, true
}

func decodeBase58(value, alphabet string) ([]byte, bool) {
	if value == "" {
		return nil, false
	}
	number := new(big.Int)
	base := big.NewInt(int64(len(alphabet)))
	digit := new(big.Int)
	for _, r := range value {
		index := strings.IndexRune(alphabet, r)
		if index < 0 {
			return nil, false
		}
		number.Mul(number, base)
		digit.SetInt64(int64(index))
		number.Add(number, digit)
	}
	leading := 0
	for leading < len(value) && value[leading] == alphabet[0] {
		leading++
	}
	out := number.Bytes()
	if len(out) == 0 {
		out = []byte{0}
	}
	result := make([]byte, leading+len(out))
	copy(result[leading:], out)
	return result, true
}

func validKnownBech32(value string) bool {
	hrp, data, ok := decodeBech32(value)
	if !ok || !bech32HRPs[hrp] || len(data) < 6 {
		return false
	}
	if hrp == "bc" || hrp == "tb" || hrp == "ltc" || hrp == "tltc" || hrp == "doge" || hrp == "tdoge" {
		return len(data) >= 8 && data[0] <= 16
	}
	return true
}

var bech32Charset = []byte{
	'q', 'p', 'z', 'r', 'y', '9', 'x', '8',
	'g', 'f', '2', 't', 'v', 'd', 'w', '0',
	's', '3', 'j', 'n', '5', '4', 'k', 'h',
	'c', 'e', '6', 'm', 'u', 'a', '7', 'l',
}

func decodeBech32(value string) (string, []byte, bool) {
	if value == "" || strings.ToLower(value) != value && strings.ToUpper(value) != value {
		return "", nil, false
	}
	value = strings.ToLower(value)
	separator := strings.LastIndexByte(value, '1')
	if separator < 1 || separator+7 > len(value) {
		return "", nil, false
	}
	hrp := value[:separator]
	dataText := value[separator+1:]
	data := make([]byte, len(dataText))
	for i := range dataText {
		pos := -1
		for index, candidate := range bech32Charset {
			if candidate == dataText[i] {
				pos = index
				break
			}
		}
		if pos < 0 {
			return "", nil, false
		}
		data[i] = byte(pos)
	}
	if bech32Polymod(append(hrpExpand(hrp), data...)) != 1 && bech32Polymod(append(hrpExpand(hrp), data...)) != 0x2bc830a3 {
		return "", nil, false
	}
	return hrp, data[:len(data)-6], true
}

func hrpExpand(hrp string) []byte {
	out := make([]byte, 0, len(hrp)*2+1)
	for i := range hrp {
		out = append(out, hrp[i]>>5)
	}
	out = append(out, 0)
	for i := range hrp {
		out = append(out, hrp[i]&31)
	}
	return out
}

func bech32Polymod(values []byte) uint32 {
	generator := [...]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	var checksum uint32 = 1
	for _, value := range values {
		top := checksum >> 25
		checksum = (checksum&0x1ffffff)<<5 ^ uint32(value)
		for i := 0; i < 5; i++ {
			if top>>i&1 != 0 {
				checksum ^= generator[i]
			}
		}
	}
	return checksum
}

func validAlgorand(value string) bool {
	decoded, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(value)
	if err != nil || len(decoded) != 36 {
		return false
	}
	sum := sha512.Sum512_256(decoded[:32])
	return equalBytes(decoded[32:], sum[:4])
}

func validStellarStrKey(value string, version byte) bool {
	decoded, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(value)
	if err != nil || len(decoded) != 35 || decoded[0] != version {
		return false
	}
	checksum := uint16(decoded[33]) | uint16(decoded[34])<<8
	return checksum == crc16CCITT(decoded[:33])
}

func validTONAddress(value string) bool {
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(decoded) != 36 || decoded[0]&0x3f != 0x11 {
		return false
	}
	checksum := uint16(decoded[34])<<8 | uint16(decoded[35])
	return checksum == crc16CCITT(decoded[:34])
}

func crc16CCITT(data []byte) uint16 {
	var crc uint16
	for _, value := range data {
		crc ^= uint16(value) << 8
		for i := 0; i < 8; i++ {
			if crc&0x8000 != 0 {
				crc = crc<<1 ^ 0x1021
			} else {
				crc <<= 1
			}
		}
	}
	return crc
}

func validSolanaKeypair(value string) bool {
	value = strings.TrimSpace(value)
	if len(value) < 2 || value[0] != '[' || value[len(value)-1] != ']' {
		return false
	}
	parts := strings.Split(value[1:len(value)-1], ",")
	if len(parts) != 64 {
		return false
	}
	for _, part := range parts {
		n, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil || n < 0 || n > 255 {
			return false
		}
	}
	return true
}

func validMnemonicWordCount(count int) bool {
	return count == 12 || count == 15 || count == 18 || count == 21 || count == 24
}

func hasPrefixBytes(value []byte, prefix ...byte) bool {
	return len(value) >= len(prefix) && equalBytes(value[:len(prefix)], prefix)
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
