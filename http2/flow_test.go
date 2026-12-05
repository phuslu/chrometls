package http2

import "testing"

func TestInflowWindowUpdateThreshold(t *testing.T) {
	const initial = 64 << 10

	t.Run("default", func(t *testing.T) {
		var f inflow
		f.init(initial, 0)
		if got := f.add(4 << 10); got != 4<<10 {
			t.Fatalf("first update = %d, want %d", got, 4<<10)
		}
	})

	t.Run("batched", func(t *testing.T) {
		var f inflow
		f.init(initial, 64<<10)
		if got := f.add(32 << 10); got != 0 {
			t.Fatalf("first update = %d, want 0", got)
		}
		if got := f.add(32 << 10); got != 64<<10 {
			t.Fatalf("second update = %d, want %d", got, 64<<10)
		}
	})

	t.Run("flush_before_window_exhaustion", func(t *testing.T) {
		var f inflow
		f.init(initial, 128<<10)
		if got := f.add(32 << 10); got != 0 {
			t.Fatalf("first update = %d, want 0", got)
		}
		if got := f.add(32 << 10); got != initial {
			t.Fatalf("exhaustion update = %d, want %d", got, initial)
		}
	})
}
