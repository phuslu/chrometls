// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package http2

import (
	"net/http"
	"testing"
)

func TestServerWindowUpdateThreshold(t *testing.T) {
	tests := []struct {
		name string
		h2   *Server
		want int32
	}{
		{
			name: "default",
			h2:   new(Server),
			want: serverDefaultWindowUpdateThreshold,
		},
		{
			name: "explicit",
			h2:   &Server{WindowUpdateThreshold: 64 << 10},
			want: 64 << 10,
		},
		{
			name: "negative falls back to default",
			h2:   &Server{WindowUpdateThreshold: -1},
			want: serverDefaultWindowUpdateThreshold,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := configFromServer(new(http.Server), tt.h2).WindowUpdateThreshold; got != tt.want {
				t.Fatalf("WindowUpdateThreshold = %d, want %d", got, tt.want)
			}
		})
	}
}
