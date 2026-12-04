package bssl

import "testing"

func BenchmarkLoadCached(b *testing.B) {
	if _, err := Load(""); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()

	for b.Loop() {
		if _, err := Load(""); err != nil {
			b.Fatal(err)
		}
	}
}
