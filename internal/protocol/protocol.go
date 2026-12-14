// Package protocol speaks Magpie's privacy-model stdin/stdout protocol.
package protocol

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"

	"github.com/liuarui/magpie-privacy-cn/internal/detector"
)

const (
	maxTexts = 1 << 20
	maxBytes = 64 << 20
)

// Scan is what Serve asks for each text in a frame.
type Scan func(string) []detector.Span

// Serve writes the hello line and then handles frames until stdin ends.
func Serve(in io.Reader, out io.Writer, name, device string, scan Scan) error {
	bw := bufio.NewWriter(out)
	if _, err := fmt.Fprintf(bw, "{\"device\":%q,\"id\":%q,\"gpu\":false,\"ms\":0}\n", device, name); err != nil {
		return err
	}
	if err := bw.Flush(); err != nil {
		return err
	}
	br := bufio.NewReader(in)
	for {
		count, err := readU32(br)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			writeError(bw, err)
			return err
		}
		if count > maxTexts {
			err = fmt.Errorf("too many texts in one frame: %d", count)
			writeError(bw, err)
			return err
		}
		texts := make([]string, int(count))
		for i := range texts {
			size, err := readU32(br)
			if err != nil {
				writeError(bw, err)
				return err
			}
			if size > maxBytes {
				err = fmt.Errorf("text %d is too long: %d bytes", i, size)
				writeError(bw, err)
				return err
			}
			data := make([]byte, int(size))
			if _, err := io.ReadFull(br, data); err != nil {
				writeError(bw, err)
				return err
			}
			texts[i] = string(data)
		}
		if err := writeResponse(bw, texts, scan); err != nil {
			return err
		}
		if err := bw.Flush(); err != nil {
			return err
		}
	}
}

func writeResponse(w *bufio.Writer, texts []string, scan Scan) error {
	if err := writeU32(w, 0); err != nil {
		return err
	}
	for _, text := range texts {
		spans := scan(text)
		if err := writeU32(w, uint32(len(spans))); err != nil {
			return err
		}
		for _, span := range spans {
			if span.Start < 0 || span.End <= span.Start || span.End > len(text) ||
				span.Score < 0 || span.Score > 1 || len(span.Label) > 255 {
				return fmt.Errorf("invalid span %+v for %d-byte text", span, len(text))
			}
			if err := writeU32(w, uint32(int32(span.Start))); err != nil {
				return err
			}
			if err := writeU32(w, uint32(int32(span.End))); err != nil {
				return err
			}
			if err := writeU32(w, math.Float32bits(float32(span.Score))); err != nil {
				return err
			}
			if err := w.WriteByte(byte(len(span.Label))); err != nil {
				return err
			}
			if _, err := w.WriteString(span.Label); err != nil {
				return err
			}
		}
	}
	return nil
}

func writeError(w *bufio.Writer, cause error) {
	_ = writeU32(w, 1)
	msg := cause.Error()
	_ = writeU32(w, uint32(len(msg)))
	_, _ = w.WriteString(msg)
	_ = w.Flush()
}

func readU32(r io.Reader) (uint32, error) {
	var b [4]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(b[:]), nil
}

func writeU32(w io.Writer, v uint32) error {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	_, err := w.Write(b[:])
	return err
}
