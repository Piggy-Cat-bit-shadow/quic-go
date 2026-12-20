package quic

import "testing"

func newClientTokenForTest(name string) *ClientToken {
	return &ClientToken{data: []byte(name), rtt: 1}
}

func sameClientToken(a, b *ClientToken) bool {
	return a == b
}

// TestLRUTokenStoreCapacityAndEviction exercises quic-go's in-memory token
// cache: per-origin ring capacity overwrites the oldest token, the origin LRU
// evicts the least recently used origin at capacity, Put on an existing origin
// refreshes its recency, and Pop consumes/removes the last token.
func TestLRUTokenStoreCapacityAndEviction(t *testing.T) {
	store := NewLRUTokenStore(2, 2).(*lruTokenStore)
	a1 := newClientTokenForTest("a1")
	a2 := newClientTokenForTest("a2")
	a3 := newClientTokenForTest("a3")
	store.Put("a", a1)
	store.Put("a", a2)
	store.Put("a", a3) // per-origin capacity 2: a1 overwritten
	if got := store.Pop("a"); !sameClientToken(got, a3) {
		t.Fatalf("first Pop(a) = %p, want last put a3=%p", got, a3)
	}
	if got := store.Pop("a"); !sameClientToken(got, a2) {
		t.Fatalf("second Pop(a) = %p, want a2=%p", got, a2)
	}
	if got := store.Pop("a"); got != nil {
		t.Fatalf("third Pop(a) = %p, want nil (a1 must have been evicted)", got)
	}

	// Origin LRU: b is older than a because the second Put(a) refreshes a.
	b1 := newClientTokenForTest("b1")
	store.Put("a", a1)
	store.Put("b", b1)
	store.Put("a", a2) // refresh a; b is now LRU
	c1 := newClientTokenForTest("c1")
	store.Put("c", c1) // capacity 2: evicts b
	if got := store.Pop("b"); got != nil {
		t.Fatalf("Pop(b) = %p, want nil after origin-LRU eviction", got)
	}
	if got := store.Pop("c"); !sameClientToken(got, c1) {
		t.Fatalf("Pop(c) = %p, want c1=%p", got, c1)
	}
	if got := store.Pop("a"); !sameClientToken(got, a2) {
		t.Fatalf("Pop(a) = %p, want refreshed a2=%p", got, a2)
	}
	if got := store.Pop("a"); !sameClientToken(got, a1) {
		t.Fatalf("Pop(a) second = %p, want a1=%p", got, a1)
	}

	// Pop consumed both tokens of origin a; a fresh Put re-creates the origin.
	a4 := newClientTokenForTest("a4")
	store.Put("a", a4)
	if got := store.Pop("a"); !sameClientToken(got, a4) {
		t.Fatalf("Pop(a) after re-create = %p, want a4=%p", got, a4)
	}
}

func TestLRUTokenStorePopEvictsEmptyOriginAndDoesNotReuseToken(t *testing.T) {
	store := NewLRUTokenStore(2, 1).(*lruTokenStore)
	tokenA := newClientTokenForTest("a")
	tokenB := newClientTokenForTest("b")
	store.Put("a", tokenA)
	store.Put("b", tokenB)
	if got := store.Pop("a"); !sameClientToken(got, tokenA) {
		t.Fatalf("Pop(a)=%p want %p", got, tokenA)
	}
	// a was removed from the LRU by Pop; a new origin c must not evict b.
	tokenC := newClientTokenForTest("c")
	store.Put("c", tokenC)
	if got := store.Pop("b"); !sameClientToken(got, tokenB) {
		t.Fatalf("Pop(b)=%p want %p after Pop(a) freed an origin slot", got, tokenB)
	}
	if got := store.Pop("a"); got != nil {
		t.Fatalf("Pop(a) returned %p twice; tokens must not be reused", got)
	}
	if got := store.Pop("c"); !sameClientToken(got, tokenC) {
		t.Fatalf("Pop(c)=%p want %p", got, tokenC)
	}
}

// TestLRUTokenStoreNonPositiveCapacityIsDisabled covers the cache-capacity
// boundary: a zero/negative origin or per-origin limit must behave as a
// disabled cache instead of panicking on Put.
func TestLRUTokenStoreNonPositiveCapacityIsDisabled(t *testing.T) {
	for _, size := range [][2]int{{0, 1}, {1, 0}, {0, 0}, {-1, 2}, {2, -1}} {
		store := NewLRUTokenStore(size[0], size[1])
		token := newClientTokenForTest("disabled")
		store.Put("origin", token)
		if got := store.Pop("origin"); got != nil {
			t.Fatalf("NewLRUTokenStore(%d, %d) returned a token from a disabled cache", size[0], size[1])
		}
	}
}
