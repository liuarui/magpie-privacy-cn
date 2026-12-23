package detector

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/base64"
	"math/big"
	"strings"
	"testing"
)

func TestCryptoAddressFormats(t *testing.T) {
	btc := makeBase58Check(0x00, bytesOf(20, 1), base58Alphabet)
	tron := makeBase58Check(0x41, bytesOf(20, 2), base58Alphabet)
	xrp := makeBase58Check(0x00, bytesOf(20, 12), xrpAlphabet)
	cosmos := makeBech32("cosmos", bytesOf(20, 3))
	cardano := makeBech32("addr", bytesOf(29, 4))
	algorand := makeAlgorand(bytesOf(32, 5))
	stellar := makeStellar(0x30, bytesOf(32, 6))
	stellarSecret := makeStellar(0x90, bytesOf(32, 7))
	solana := makeBase58(bytesOf(32, 8), base58Alphabet)
	evm := "0x0123456789abcdef0123456789abcdef01234567"
	ton := makeTONAddress(bytesOf(32, 10))
	text := strings.Join([]string{
		"BTC wallet " + btc,
		"TRON address " + tron,
		"XRP address " + xrp,
		"Cosmos wallet " + cosmos,
		"Cardano address " + cardano,
		"Algorand wallet " + algorand,
		"Stellar address " + stellar,
		"Stellar secret " + stellarSecret,
		"Solana wallet " + solana,
		"Ethereum address " + evm,
		"TON wallet " + ton,
	}, "\n")

	spans := NewWith(RuleLabels()).Scan(text)
	want := map[string]string{
		btc:           "CRYPTO_ADDRESS",
		tron:          "CRYPTO_ADDRESS",
		xrp:           "CRYPTO_ADDRESS",
		cosmos:        "CRYPTO_ADDRESS",
		cardano:       "CRYPTO_ADDRESS",
		algorand:      "CRYPTO_ADDRESS",
		stellar:       "CRYPTO_ADDRESS",
		solana:        "CRYPTO_ADDRESS",
		evm:           "CRYPTO_ADDRESS",
		ton:           "CRYPTO_ADDRESS",
		stellarSecret: "CRYPTO_PRIVATE_KEY",
	}
	got := map[string]string{}
	for _, span := range spans {
		got[text[span.Start:span.End]] = span.Label
	}
	for value, label := range want {
		if got[value] != label {
			t.Errorf("%q: got %q, want %q (all %+v)", value, got[value], label, got)
		}
	}
	if len(got) != len(want) {
		t.Errorf("got %d crypto addresses, want %d: %+v", len(got), len(want), got)
	}
}

func TestCryptoPrivateKeysAndSeedPhrases(t *testing.T) {
	wif := makeBase58Check(0x80, append(bytesOf(32, 7), 0x01), base58Alphabet)
	xprvPayload := append([]byte{0x04, 0x88, 0xad, 0xe4, 0x00, 0x00, 0x00, 0x00, 0x00}, bytesOf(69, 8)...)
	xprv := makeBase58CheckPayload(xprvPayload, base58Alphabet)
	hexKey := "0x" + strings.Repeat("ab", 32)
	cardanoKey := makeBech32("acct_xsk", bytesOf(32, 11))
	mnemonic := "abandon ability able about above absent absorb abstract absurd abuse access accident"
	keypair := "[" + strings.Repeat("7, ", 63) + "7]"
	text := strings.Join([]string{
		"Bitcoin private key: " + wif,
		"extended private key = " + xprv,
		"Ethereum private key: " + hexKey,
		"Cardano extended private key: " + cardanoKey,
		"mnemonic: " + mnemonic,
		"Solana secretKey: " + keypair,
	}, "\n")

	spans := NewWith(RuleLabels()).Scan(text)
	want := map[string]string{
		wif:        "CRYPTO_PRIVATE_KEY",
		xprv:       "CRYPTO_PRIVATE_KEY",
		hexKey:     "CRYPTO_PRIVATE_KEY",
		cardanoKey: "CRYPTO_PRIVATE_KEY",
		mnemonic:   "CRYPTO_SEED",
		keypair:    "CRYPTO_PRIVATE_KEY",
	}
	got := map[string]string{}
	for _, span := range spans {
		got[text[span.Start:span.End]] = span.Label
	}
	for value, label := range want {
		if got[value] != label {
			t.Errorf("%q: got %q, want %q (all %+v)", value, got[value], label, got)
		}
	}
	if len(got) != len(want) {
		t.Errorf("got %d crypto secrets, want %d: %+v", len(got), len(want), got)
	}
}

func TestCryptoFalsePositiveGuards(t *testing.T) {
	randomBase58 := makeBase58(bytesOf(32, 9), base58Alphabet)
	invalidBTC := btcWithBadChecksum()
	for _, text := range []string{
		"The assistant should explain wallet addresses, private keys, seed phrases, Ethereum, Solana, Base and account settings in plain English.",
		"Use the system prompt to describe how address validation and contract accounts work. Never reveal secrets.",
		"Explain wallet addresses and private keys in a beginner-friendly prompt.",
		"commit 0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		randomBase58,
		"wallet address: 0x0123456789",
		invalidBTC,
		"abandon ability able about above absent absorb abstract absurd abuse access accident",
		"seed phrase: one two three four five six seven eight nine ten eleven twelve thirteen",
	} {
		if spans := NewWith(RuleLabels()).Scan(text); len(spans) != 0 {
			t.Errorf("unexpected crypto match for %q: %+v", text, spans)
		}
	}
}

func bytesOf(length, value int) []byte {
	out := make([]byte, length)
	for i := range out {
		out[i] = byte(value + i%13)
	}
	return out
}

func makeBase58Check(version byte, payload []byte, alphabet string) string {
	return makeBase58CheckPayload(append([]byte{version}, payload...), alphabet)
}

func makeBase58CheckPayload(payload []byte, alphabet string) string {
	first := sha256.Sum256(payload)
	second := sha256.Sum256(first[:])
	return makeBase58(append(payload, second[:4]...), alphabet)
}

func makeBase58(payload []byte, alphabet string) string {
	if len(payload) == 0 {
		return string(alphabet[0])
	}
	number := new(big.Int)
	number.SetBytes(payload)
	base := big.NewInt(int64(len(alphabet)))
	var out []byte
	for number.Sign() > 0 {
		quotient, remainder := new(big.Int), new(big.Int)
		quotient.QuoRem(number, base, remainder)
		out = append(out, alphabet[remainder.Int64()])
		number = quotient
	}
	for _, value := range payload {
		if value != 0 {
			break
		}
		out = append(out, alphabet[0])
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return string(out)
}

func makeBech32(hrp string, payload []byte) string {
	data := convertBits(payload, 8, 5, true)
	values := append(append([]byte{}, data...), 0, 0, 0, 0, 0, 0)
	mod := bech32Polymod(append(hrpExpand(hrp), values...)) ^ 1
	for i := 0; i < 6; i++ {
		values[len(data)+i] = byte(mod >> uint(5*(5-i)) & 31)
	}
	var builder strings.Builder
	builder.WriteString(hrp)
	builder.WriteByte('1')
	for _, value := range values {
		builder.WriteByte(bech32Charset[value])
	}
	return builder.String()
}

func convertBits(data []byte, from, to uint, pad bool) []byte {
	var acc uint
	var bits uint
	maxv := uint((1 << to) - 1)
	var out []byte
	for _, value := range data {
		acc = (acc << from) | uint(value)
		bits += from
		for bits >= to {
			bits -= to
			out = append(out, byte((acc>>bits)&maxv))
		}
	}
	if pad && bits > 0 {
		out = append(out, byte((acc<<(to-bits))&maxv))
	}
	return out
}

func makeAlgorand(payload []byte) string {
	sum := sha512.Sum512_256(payload)
	return strings.TrimRight(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(append(payload, sum[:4]...)), "=")
}

func makeStellar(version byte, payload []byte) string {
	data := append([]byte{version}, payload...)
	checksum := crc16CCITT(data)
	data = append(data, byte(checksum), byte(checksum>>8))
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(data)
}

func makeTONAddress(hash []byte) string {
	payload := append([]byte{0x11, 0x00}, hash...)
	checksum := crc16CCITT(payload)
	payload = append(payload, byte(checksum>>8), byte(checksum))
	return base64.RawURLEncoding.EncodeToString(payload)
}

func btcWithBadChecksum() string {
	value := makeBase58Check(0x00, bytesOf(20, 11), base58Alphabet)
	last := value[len(value)-1]
	if last == '1' {
		last = '2'
	} else {
		last = '1'
	}
	return value[:len(value)-1] + string(last)
}
