package chrometls

import "testing"

func BenchmarkLoadCached(b *testing.B) {
	if _, err := bsslLoad(""); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()

	for b.Loop() {
		if _, err := bsslLoad(""); err != nil {
			b.Fatal(err)
		}
	}
}
