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

func TestChromeSkipsRedundantTableSizeUpdate(t *testing.T) {
	var buf bytes.Buffer
	enc := NewEncoder(&buf)
	enc.SetChromeIndexingPolicy(true)
	enc.SetMaxDynamicTableSizeLimit(1 << 20)

	// Advertising the default 4096 size must not emit a redundant table update.
	enc.SetMaxDynamicTableSize(4096)
	if err := enc.WriteField(HeaderField{Name: ":method", Value: "GET"}); err != nil {
		t.Fatal(err)
	}
	if got := buf.Bytes(); len(got) != 1 || got[0] != 0x82 {
		t.Fatalf("encoded :method after default table size = %x, want [82] without table size update", got)
	}

	// Changing down then back up before the next header block must still emit both updates.
	buf.Reset()
	enc.SetMaxDynamicTableSize(2048)
	enc.SetMaxDynamicTableSize(4096)
	if err := enc.WriteField(HeaderField{Name: ":method", Value: "GET"}); err != nil {
		t.Fatal(err)
	}
	got := buf.Bytes()
	if len(got) < 2 || (got[0]&0xe0) != 0x20 {
		t.Fatalf("encoded :method after shrink+grow = %x, want table size updates prefix", got)
	}
}
