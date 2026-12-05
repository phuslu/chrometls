// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package hpack

import (
	"bytes"
	"testing"
)

func TestChromeIndexingPolicy(t *testing.T) {
	var buf bytes.Buffer
	enc := NewEncoder(&buf)
	enc.SetChromeIndexingPolicy(true)

	if err := enc.WriteField(HeaderField{Name: ":path", Value: "/not-static"}); err != nil {
		t.Fatal(err)
	}
	got := buf.Bytes()
	if len(got) == 0 || got[0] != 0x05 {
		t.Fatalf("encoded :path = %x, want non-indexed indexed-name literal starting with 0x05", got)
	}
	firstPath := append([]byte(nil), got...)
	buf.Reset()
	if err := enc.WriteField(HeaderField{Name: ":path", Value: "/not-static"}); err != nil {
		t.Fatal(err)
	}
	if secondPath := buf.Bytes(); !bytes.Equal(secondPath, firstPath) {
		t.Fatalf("second encoded :path = %x, want unchanged non-indexed form %x", secondPath, firstPath)
	}

	buf.Reset()
	if err := enc.WriteField(HeaderField{Name: ":authority", Value: "example.com"}); err != nil {
		t.Fatal(err)
	}
	got = buf.Bytes()
	if len(got) == 0 || got[0] != 0x41 {
		t.Fatalf("encoded :authority = %x, want incremental indexed-name literal starting with 0x41", got)
	}
}
