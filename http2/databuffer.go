// Copyright 2014 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package http2

import (
	"errors"
	"fmt"
	"sync"
)

// Buffer chunks are allocated from a pool to reduce pressure on GC.
// The maximum wasted space per dataBuffer is 2x the largest size class,
// which happens when the dataBuffer has multiple chunks and there is
// one unread byte in both the first and last chunks. We use a few size
// classes to minimize overheads for servers that typically receive very
// small request bodies.
//
// TODO: Benchmark to determine if the pools are necessary. The GC may have
// improved enough that we can instead allocate chunks like this:
// make([]byte, max(16<<10, expectedBytesRemaining))
var dataChunkPools = [...]sync.Pool{
	{New: func() interface{} { return new([1 << 10]byte) }},
	{New: func() interface{} { return new([2 << 10]byte) }},
	{New: func() interface{} { return new([4 << 10]byte) }},
	{New: func() interface{} { return new([8 << 10]byte) }},
	{New: func() interface{} { return new([16 << 10]byte) }},
	{New: func() interface{} { return new([32 << 10]byte) }},
	{New: func() interface{} { return new([64 << 10]byte) }},
}

func getDataBufferChunk(size int64) []byte {
	switch {
	case size <= 1<<10:
		return dataChunkPools[0].Get().(*[1 << 10]byte)[:]
	case size <= 2<<10:
		return dataChunkPools[1].Get().(*[2 << 10]byte)[:]
	case size <= 4<<10:
		return dataChunkPools[2].Get().(*[4 << 10]byte)[:]
	case size <= 8<<10:
		return dataChunkPools[3].Get().(*[8 << 10]byte)[:]
	case size <= 16<<10:
		return dataChunkPools[4].Get().(*[16 << 10]byte)[:]
	case size <= 32<<10:
		return dataChunkPools[5].Get().(*[32 << 10]byte)[:]
	default:
		return dataChunkPools[6].Get().(*[64 << 10]byte)[:]
	}
}

func putDataBufferChunk(p []byte) {
	switch len(p) {
	case 1 << 10:
		dataChunkPools[0].Put((*[1 << 10]byte)(p))
	case 2 << 10:
		dataChunkPools[1].Put((*[2 << 10]byte)(p))
	case 4 << 10:
		dataChunkPools[2].Put((*[4 << 10]byte)(p))
	case 8 << 10:
		dataChunkPools[3].Put((*[8 << 10]byte)(p))
	case 16 << 10:
		dataChunkPools[4].Put((*[16 << 10]byte)(p))
	case 32 << 10:
		dataChunkPools[5].Put((*[32 << 10]byte)(p))
	case 64 << 10:
		dataChunkPools[6].Put((*[64 << 10]byte)(p))
	default:
		panic(fmt.Sprintf("unexpected buffer len=%v", len(p)))
	}
}

type dataChunkSlice struct {
	chunk []byte // full pooled slice to pass to putDataBufferChunk
	data  []byte // subslice containing unread payload bytes
}

// dataBuffer is an io.ReadWriter backed by a list of data chunks.
// Each dataBuffer is used to read DATA frames on a single stream.
// The buffer is divided into chunks so the server can limit the
// total memory used by a single connection without limiting the
// request body size on any single stream.
type dataBuffer struct {
	chunks   [][]byte
	head     int   // index of first live chunk in chunks
	r        int   // next byte to read is chunks[head][r]
	w        int   // next byte to write is chunks[len(chunks)-1][w]
	size     int   // total buffered bytes
	expected int64 // we expect at least this many bytes in future Write calls (ignored if <= 0)
}

var errReadEmpty = errors.New("read from empty dataBuffer")

// Read copies bytes from the buffer into p.
// It is an error to read when no data is available.
func (b *dataBuffer) Read(p []byte) (int, error) {
	if b.size == 0 {
		return 0, errReadEmpty
	}
	var ntotal int
	for len(p) > 0 && b.size > 0 {
		readFrom := b.bytesFromFirstChunk()
		n := copy(p, readFrom)
		p = p[n:]
		ntotal += n
		b.r += n
		b.size -= n
		// If the first chunk has been consumed, advance to the next chunk.
		if b.r == len(b.chunks[b.head]) {
			b.popFirstChunk()
		} else if b.size == 0 {
			// Single partially filled chunk is now completely empty; reset offsets
			// so subsequent writes can reuse it from the beginning.
			b.r = 0
			b.w = 0
		}
	}
	return ntotal, nil
}

func (b *dataBuffer) popFirstChunk() {
	putDataBufferChunk(b.chunks[b.head])
	b.chunks[b.head] = nil
	b.head++
	b.r = 0
	if b.head == len(b.chunks) {
		b.chunks = b.chunks[:0]
		b.head = 0
		b.w = 0
	}
}

// popChunks detaches up to len(dst) chunks from the front of the buffer,
// returning their pooled backing slices and unread payload subslices.
// The caller owns the returned chunks and must call putDataBufferChunk on each
// once finished reading data. If maxBytes >= 0, at most maxBytes bytes are
// detached; if a chunk exceeds the remaining maxBytes, only a prefix is copied
// out into a slice or stopped before exceeding maxBytes.
func (b *dataBuffer) popChunks(dst []dataChunkSlice) (count int, totalBytes int) {
	for count < len(dst) && b.size > 0 {
		chunk := b.chunks[b.head]
		var data []byte
		if len(b.chunks)-b.head == 1 {
			data = chunk[b.r:b.w]
		} else {
			data = chunk[b.r:]
		}
		b.chunks[b.head] = nil
		b.head++
		b.r = 0
		b.size -= len(data)
		if b.head == len(b.chunks) {
			b.chunks = b.chunks[:0]
			b.head = 0
			b.w = 0
		}
		if len(data) == 0 {
			putDataBufferChunk(chunk)
			continue
		}
		dst[count] = dataChunkSlice{chunk: chunk, data: data}
		count++
		totalBytes += len(data)
	}
	return count, totalBytes
}

func (b *dataBuffer) release() {
	for i := b.head; i < len(b.chunks); i++ {
		if b.chunks[i] != nil {
			putDataBufferChunk(b.chunks[i])
			b.chunks[i] = nil
		}
	}
	b.chunks = b.chunks[:0]
	b.head = 0
	b.r = 0
	b.w = 0
	b.size = 0
}

func (b *dataBuffer) bytesFromFirstChunk() []byte {
	if len(b.chunks)-b.head == 1 {
		return b.chunks[b.head][b.r:b.w]
	}
	return b.chunks[b.head][b.r:]
}

// Len returns the number of bytes of the unread portion of the buffer.
func (b *dataBuffer) Len() int {
	return b.size
}

// Write appends p to the buffer.
func (b *dataBuffer) Write(p []byte) (int, error) {
	ntotal := len(p)
	for len(p) > 0 {
		// If the last chunk is empty, allocate a new chunk. Try to allocate
		// enough to fully copy p plus any additional bytes we expect to
		// receive. However, this may allocate less than len(p).
		want := max(int64(len(p)), b.expected)
		chunk := b.lastChunkOrAlloc(want)
		n := copy(chunk[b.w:], p)
		p = p[n:]
		b.w += n
		b.size += n
		b.expected -= int64(n)
	}
	return ntotal, nil
}

func (b *dataBuffer) lastChunkOrAlloc(want int64) []byte {
	if len(b.chunks) > b.head {
		last := b.chunks[len(b.chunks)-1]
		if b.w < len(last) {
			return last
		}
	}
	if b.head > 0 && len(b.chunks) == cap(b.chunks) {
		n := copy(b.chunks, b.chunks[b.head:])
		clear(b.chunks[n:])
		b.chunks = b.chunks[:n]
		b.head = 0
	}
	chunk := getDataBufferChunk(want)
	b.chunks = append(b.chunks, chunk)
	b.w = 0
	return chunk
}
