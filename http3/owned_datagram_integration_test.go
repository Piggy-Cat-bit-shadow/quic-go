package http3

// Loopback proof that http3.sendDatagramsOwned works against the real QUIC
// transport, for both the no-headroom copying route and the in-place-prefix
// route. The unit tests around the helper use a simulated send function; this
// test lets the real Conn.SendDatagramsOwned validate, queue, serialize and
// release the frames, and reads the framed payloads back from a real peer.
//
// Covered here:
//   - success: each payload arrives exactly once with its quarter-stream-ID
//     prefix and payload intact, and each original owner is released once;
//   - oversized last payload: the whole batch is refused, no earlier payload
//     reaches the peer, no owner is released, and every original buffer keeps
//     its layout and bytes;
//   - closed connection: the refusal path leaves both copying-route and
//     in-place-prefix buffers exactly as the caller passed them.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/quicvarint"
)

type ownedHTTP3DeliveryPayload struct {
	storage  []byte
	start    int
	releases atomic.Int32
}

func newOwnedHTTP3DeliveryPayload(payload []byte, headroom int) *ownedHTTP3DeliveryPayload {
	storage := make([]byte, headroom+len(payload))
	copy(storage[headroom:], payload)
	return &ownedHTTP3DeliveryPayload{storage: storage, start: headroom}
}

func (p *ownedHTTP3DeliveryPayload) Bytes() []byte { return p.storage[p.start:] }

func (p *ownedHTTP3DeliveryPayload) Prepend(n int) []byte {
	if p.start < n {
		return nil
	}
	p.start -= n
	return p.storage[p.start : p.start+n]
}

func (p *ownedHTTP3DeliveryPayload) Advance(n int) { p.start += n }

func (p *ownedHTTP3DeliveryPayload) Release() { p.releases.Add(1) }

func ownedHTTP3TestCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func setupOwnedHTTP3Loopback(t *testing.T) (*quic.Conn, *quic.Conn, context.Context) {
	t.Helper()
	const alpn = "http3-owned-batch-integration"
	certificate := ownedHTTP3TestCertificate(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	t.Cleanup(cancel)

	listener, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{certificate},
		NextProtos:   []string{alpn},
	}, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	type acceptResult struct {
		conn *quic.Conn
		err  error
	}
	accepted := make(chan acceptResult, 1)
	go func() {
		conn, acceptErr := listener.Accept(ctx)
		accepted <- acceptResult{conn: conn, err: acceptErr}
	}()

	clientConn, err := quic.DialAddr(ctx, listener.Addr().String(), &tls.Config{
		InsecureSkipVerify: true, // loopback self-signed certificate
		NextProtos:         []string{alpn},
	}, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = clientConn.CloseWithError(0, "") })

	var serverConn *quic.Conn
	select {
	case result := <-accepted:
		if result.err != nil {
			t.Fatalf("accept: %v", result.err)
		}
		serverConn = result.conn
	case <-ctx.Done():
		t.Fatalf("accept timed out: %v", context.Cause(ctx))
	}
	t.Cleanup(func() { _ = serverConn.CloseWithError(0, "") })

	select {
	case <-serverConn.HandshakeComplete():
	case <-ctx.Done():
		t.Fatalf("server handshake timed out: %v", context.Cause(ctx))
	}
	select {
	case <-clientConn.HandshakeComplete():
	case <-ctx.Done():
		t.Fatalf("client handshake timed out: %v", context.Cause(ctx))
	}
	return serverConn, clientConn, ctx
}

func TestSendDatagramsOwnedLoopbackSuccessAndRefusal(t *testing.T) {
	serverConn, clientConn, ctx := setupOwnedHTTP3Loopback(t)
	serverHTTP3Conn := newRawConn(serverConn, true, 0, nil, nil, nil, nil)
	const streamID = quic.StreamID(4 * 12345) // 2-byte quarter-stream-ID prefix
	quarterStreamID := uint64(streamID / 4)

	// Success through the no-headroom copying route.
	originals := [][]byte{[]byte("alpha"), bytes.Repeat([]byte{0x42}, 17), []byte("omega")}
	payloads := make([]OwnedDatagramPayload, len(originals))
	owners := make([]*ownedHTTP3DeliveryPayload, len(originals))
	for i, original := range originals {
		owner := newOwnedHTTP3DeliveryPayload(original, 0)
		owners[i] = owner
		payloads[i] = owner
	}
	if err := serverHTTP3Conn.sendDatagramsOwned(streamID, payloads); err != nil {
		t.Fatalf("copying sendDatagramsOwned: %v", err)
	}
	for i, original := range originals {
		received, err := clientConn.ReceiveDatagram(ctx)
		if err != nil {
			t.Fatalf("client ReceiveDatagram %d: %v", i, err)
		}
		gotQuarterStreamID, consumed, err := quicvarint.Parse(received)
		if err != nil || gotQuarterStreamID != quarterStreamID {
			t.Fatalf("datagram %d prefix=(%d,%v), want %d: %v", i, gotQuarterStreamID, err, quarterStreamID, err)
		}
		if !bytes.Equal(received[consumed:], original) {
			t.Fatalf("datagram %d payload=%x, want %x", i, received[consumed:], original)
		}
		if got := owners[i].releases.Load(); got != 1 {
			t.Fatalf("accepted owner %d was released %d times, want 1", i, got)
		}
		if owners[i].start != 0 || !bytes.Equal(owners[i].Bytes(), original) {
			t.Fatalf("accepted owner %d original layout changed: start=%d bytes=%x", i, owners[i].start, owners[i].Bytes())
		}
	}

	// Refusal through the same copying route: a later oversized payload must
	// reject the whole batch before the first two are queued.
	goodFirst := []byte("would-be-first")
	goodSecond := []byte("would-be-second")
	tooBig := make([]byte, 8*1024)
	refusedOriginals := [][]byte{goodFirst, goodSecond, tooBig}
	refusedPayloads := make([]OwnedDatagramPayload, len(refusedOriginals))
	refusedOwners := make([]*ownedHTTP3DeliveryPayload, len(refusedOriginals))
	for i, original := range refusedOriginals {
		owner := newOwnedHTTP3DeliveryPayload(original, 0)
		refusedOwners[i] = owner
		refusedPayloads[i] = owner
	}
	err := serverHTTP3Conn.sendDatagramsOwned(streamID, refusedPayloads)
	if err == nil {
		t.Fatal("a batch whose last payload is oversized must be refused")
	}
	for i, owner := range refusedOwners {
		if got := owner.releases.Load(); got != 0 {
			t.Fatalf("refused owner %d was released %d times, want 0", i, got)
		}
		if owner.start != 0 || !bytes.Equal(owner.Bytes(), refusedOriginals[i]) {
			t.Fatalf("refused owner %d changed: start=%d bytes=%x", i, owner.start, owner.Bytes())
		}
	}
	noDatagramCtx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
	defer cancel()
	if unexpected, receiveErr := clientConn.ReceiveDatagram(noDatagramCtx); receiveErr == nil {
		t.Fatalf("refused batch leaked a datagram to the peer: %q", unexpected)
	}

	// The single-frame no-headroom fallback is unchanged (sendDatagram) and
	// must keep its own success and refusal behavior: one framed datagram on
	// success with exactly one release; zero releases and untouched bytes on
	// an oversized refusal.
	singleOriginal := []byte("single-no-headroom")
	singleOwner := newOwnedHTTP3DeliveryPayload(singleOriginal, 0)
	if err := serverHTTP3Conn.sendDatagramOwned(streamID, singleOwner); err != nil {
		t.Fatalf("single copying sendDatagramOwned: %v", err)
	}
	singleReceived, err := clientConn.ReceiveDatagram(ctx)
	if err != nil {
		t.Fatalf("client ReceiveDatagram for single datagram: %v", err)
	}
	gotQuarterStreamID, consumed, err := quicvarint.Parse(singleReceived)
	if err != nil || gotQuarterStreamID != quarterStreamID {
		t.Fatalf("single datagram prefix=(%d,%v), want %d: %v", gotQuarterStreamID, err, quarterStreamID, err)
	}
	if !bytes.Equal(singleReceived[consumed:], singleOriginal) {
		t.Fatalf("single datagram payload=%x, want %x", singleReceived[consumed:], singleOriginal)
	}
	if got := singleOwner.releases.Load(); got != 1 {
		t.Fatalf("single accepted owner was released %d times, want 1", got)
	}
	if singleOwner.start != 0 || !bytes.Equal(singleOwner.Bytes(), singleOriginal) {
		t.Fatalf("single accepted owner layout changed: start=%d bytes=%x", singleOwner.start, singleOwner.Bytes())
	}

	singleTooBig := make([]byte, 8*1024)
	singleRefusedOwner := newOwnedHTTP3DeliveryPayload(singleTooBig, 0)
	if err := serverHTTP3Conn.sendDatagramOwned(streamID, singleRefusedOwner); err == nil {
		t.Fatal("single oversized no-headroom datagram must be refused")
	}
	if got := singleRefusedOwner.releases.Load(); got != 0 {
		t.Fatalf("single refused owner was released %d times, want 0", got)
	}
	if singleRefusedOwner.start != 0 || !bytes.Equal(singleRefusedOwner.Bytes(), singleTooBig) {
		t.Fatalf("single refused owner changed: start=%d bytes=%x", singleRefusedOwner.start, singleRefusedOwner.Bytes())
	}

	// Close the connection, then verify the refusal paths at the HTTP/3 layer:
	// copying buffers stay byte-identical with zero releases, and headroom
	// prefixes written before the transport call are rolled back.
	_ = serverConn.CloseWithError(0, "")
	<-serverConn.Context().Done()

	closedCopyOriginals := [][]byte{[]byte("copy-one"), []byte("copy-two")}
	closedCopyPayloads := make([]OwnedDatagramPayload, len(closedCopyOriginals))
	closedCopyOwners := make([]*ownedHTTP3DeliveryPayload, len(closedCopyOriginals))
	for i, original := range closedCopyOriginals {
		owner := newOwnedHTTP3DeliveryPayload(original, 0)
		closedCopyOwners[i], closedCopyPayloads[i] = owner, owner
	}
	if err := serverHTTP3Conn.sendDatagramsOwned(streamID, closedCopyPayloads); err == nil {
		t.Fatal("sendDatagramsOwned on a closed connection must return an error")
	}
	for i, owner := range closedCopyOwners {
		if got := owner.releases.Load(); got != 0 {
			t.Fatalf("closed copying owner %d was released %d times, want 0", i, got)
		}
		if owner.start != 0 || !bytes.Equal(owner.Bytes(), closedCopyOriginals[i]) {
			t.Fatalf("closed copying owner %d changed: start=%d bytes=%x", i, owner.start, owner.Bytes())
		}
	}

	closedHeadroomOriginals := [][]byte{[]byte("headroom-one"), []byte("headroom-two")}
	closedHeadroomPayloads := make([]OwnedDatagramPayload, len(closedHeadroomOriginals))
	closedHeadroomOwners := make([]*ownedHTTP3DeliveryPayload, len(closedHeadroomOriginals))
	const headroom = 8
	for i, original := range closedHeadroomOriginals {
		owner := newOwnedHTTP3DeliveryPayload(original, headroom)
		closedHeadroomOwners[i], closedHeadroomPayloads[i] = owner, owner
	}
	if err := serverHTTP3Conn.sendDatagramsOwned(streamID, closedHeadroomPayloads); err == nil {
		t.Fatal("headroom sendDatagramsOwned on a closed connection must return an error")
	}
	for i, owner := range closedHeadroomOwners {
		if got := owner.releases.Load(); got != 0 {
			t.Fatalf("closed headroom owner %d was released %d times, want 0", i, got)
		}
		if owner.start != headroom || !bytes.Equal(owner.Bytes(), closedHeadroomOriginals[i]) {
			t.Fatalf("closed headroom owner %d changed: start=%d bytes=%x", i, owner.start, owner.Bytes())
		}
	}
}
