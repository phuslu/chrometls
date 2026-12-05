package chrometls

import "testing"

func TestCombinePackedResult(t *testing.T) {
	tests := []struct {
		name        string
		r1          uintptr
		r2          uintptr
		pointerSize uintptr
		want        uint64
	}{
		{
			name:        "32-bit split return",
			r1:          0x89abcdef,
			r2:          0x00123456,
			pointerSize: 4,
			want:        0x0012345689abcdef,
		},
		{
			name:        "64-bit single return",
			r1:          0x89abcdef,
			r2:          0x00123456,
			pointerSize: 8,
			want:        0x89abcdef,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := bsslCombinePackedResult(tt.r1, tt.r2, tt.pointerSize); got != tt.want {
				t.Fatalf("bsslCombinePackedResult() = %#x, want %#x", got, tt.want)
			}
		})
	}
}
