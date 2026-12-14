package protocol

import (
	"bytes"
	"io"
	"math"
	"strings"
	"testing"

	"github.com/liuarui/magpie-privacy-cn/internal/detector"
)

func TestServeFrames(t *testing.T) {
	var in bytes.Buffer
	writeTexts(&in, "abc", "")
	var out bytes.Buffer
	err := Serve(&in, &out, "test", "cpu", func(text string) []detector.Span {
		if text == "abc" {
			return []detector.Span{{Start: 0, End: 3, Label: "account_number", Score: 0.9}}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	hello, rest := splitHello(t, out.Bytes())
	if !strings.Contains(hello, `"device":"cpu"`) || !strings.Contains(hello, `"id":"test"`) {
		t.Fatalf("hello = %q", hello)
	}
	r := bytes.NewReader(rest)
	if status := mustU32(t, r); status != 0 {
		t.Fatalf("status = %d", status)
	}
	if n := mustU32(t, r); n != 1 {
		t.Fatalf("first count = %d", n)
	}
	if start, end := mustU32(t, r), mustU32(t, r); start != 0 || end != 3 {
		t.Fatalf("span = %d..%d", start, end)
	}
	score := math.Float32frombits(mustU32(t, r))
	label := string(mustBytes(t, r, int(mustByte(t, r))))
	if score != 0.9 || label != "account_number" {
		t.Fatalf("span = %.3f %q", score, label)
	}
	if n := mustU32(t, r); n != 0 {
		t.Fatalf("empty text count = %d", n)
	}
	if r.Len() != 0 {
		t.Fatalf("%d trailing bytes", r.Len())
	}
}

func TestActualDetector(t *testing.T) {
	text := "车辆 " + "\u7ca4B12345" + "，电话 " + "010" + "-" + "62345678"
	var in bytes.Buffer
	writeTexts(&in, text)
	var out bytes.Buffer
	if err := Serve(&in, &out, "test", "cpu", detector.New().Scan); err != nil {
		t.Fatal(err)
	}
	_, rest := splitHello(t, out.Bytes())
	r := bytes.NewReader(rest)
	if status := mustU32(t, r); status != 0 {
		t.Fatalf("status = %d", status)
	}
	if n := mustU32(t, r); n != 2 {
		t.Fatalf("detected %d spans, want 2", n)
	}
	for i := 0; i < 2; i++ {
		_ = mustU32(t, r)
		_ = mustU32(t, r)
		_ = math.Float32frombits(mustU32(t, r))
		_ = mustBytes(t, r, int(mustByte(t, r)))
	}
}

func TestErrorFrame(t *testing.T) {
	var in bytes.Buffer
	in.Write([]byte{1, 0, 0, 0, 8, 0, 0, 0, 'x'})
	var out bytes.Buffer
	err := Serve(&in, &out, "test", "cpu", func(string) []detector.Span { return nil })
	if err == nil {
		t.Fatal("Serve accepted a truncated text")
	}
	_, rest := splitHello(t, out.Bytes())
	r := bytes.NewReader(rest)
	if status := mustU32(t, r); status != 1 {
		t.Fatalf("status = %d, want 1", status)
	}
	if msg := string(mustBytes(t, r, int(mustU32(t, r)))); !strings.Contains(msg, "unexpected EOF") {
		t.Fatalf("error = %q", msg)
	}
}

func writeTexts(w io.Writer, texts ...string) {
	_ = writeU32(w, uint32(len(texts)))
	for _, text := range texts {
		_ = writeU32(w, uint32(len(text)))
		_, _ = io.WriteString(w, text)
	}
}

func splitHello(t *testing.T, b []byte) (string, []byte) {
	t.Helper()
	i := bytes.IndexByte(b, '\n')
	if i < 0 {
		t.Fatal("no hello line")
	}
	return string(b[:i]), b[i+1:]
}

func mustU32(t *testing.T, r io.Reader) uint32 {
	t.Helper()
	v, err := readU32(r)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func mustByte(t *testing.T, r io.Reader) byte {
	t.Helper()
	var b [1]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		t.Fatal(err)
	}
	return b[0]
}

func mustBytes(t *testing.T, r io.Reader, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		t.Fatal(err)
	}
	return b
}
