package http3

import "testing"

// TestRemoveClientDoesNotEvictReplacement covers the stale-cleanup side of the HTTP/3
// connection pool. Two requests can obtain the same pool entry before its dial fails.
// Both wait for cl.dialing, then both take the dialErr path and call removeClient. If
// the first one deletes the entry and a third request starts a replacement dial before
// the second wakes up, an unconditional delete by hostname ejects the replacement.
// The replacement's connection is no longer reachable from the pool, so neither Close
// nor CloseIdleConnections can release it.
//
// The regression is the identity check in removeClient: a cleanup for the stale entry
// must leave a different entry in the map alone.
func TestRemoveClientDoesNotEvictReplacement(t *testing.T) {
	const hostname = "example.org:443"
	stale := &roundTripperWithCount{}
	replacement := &roundTripperWithCount{}
	transport := &Transport{clients: map[string]*roundTripperWithCount{hostname: replacement}}

	transport.removeClient(hostname, stale)
	if got := transport.clients[hostname]; got != replacement {
		t.Fatalf("stale cleanup evicted the replacement client: pool entry=%p, want %p", got, replacement)
	}

	transport.removeClient(hostname, replacement)
	if got, ok := transport.clients[hostname]; ok {
		t.Fatalf("cleanup for the current client did not remove it: pool entry=%p", got)
	}
}
