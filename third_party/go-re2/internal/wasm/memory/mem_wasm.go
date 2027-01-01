//go:build wasm

package memory

// Memory is the linear memory of RE2 when this package itself runs in WebAssembly.
//
// mem_other.go allocates the maximum size up front, because its memory must not move while another
// thread uses it. A Go WebAssembly module has one thread, and the generated code reads the slice
// again for every access, so here the memory can move: it starts small and grows on demand.
type Memory struct {
	Buf []byte
	Max int64
}

func (m *Memory) Slice() *[]byte {
	return &m.Buf
}

func (m *Memory) Grow(delta, _ int64) int64 {
	old := int64(len(m.Buf) >> 16)
	if delta == 0 {
		return old
	}
	pages := old + delta
	if delta < 0 || pages > m.Max {
		return -1
	}

	size := int(pages) << 16
	if size > cap(m.Buf) {
		// Grow by a quarter at least, so that many small steps do not copy the memory each time.
		capacity := min(max(size, cap(m.Buf)+cap(m.Buf)/4), int(m.Max)<<16)
		buf := make([]byte, size, capacity)
		copy(buf, m.Buf)
		m.Buf = buf
		return old
	}
	m.Buf = m.Buf[:size]
	return old
}

func (m *Memory) Close() error {
	m.Buf = nil
	return nil
}
