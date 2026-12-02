package congestion

import (
	"testing"

	"github.com/sagernet/quic-go/internal/monotime"
	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/internal/utils"
)

// An ACK-only packet carries no retransmittable data, so it must not consume
// the pacer's token budget. The pre-merge code called pacer.SentPacket before
// checking isRetransmittable and therefore paced ACK-only packets as if they
// were data.
//
// This is the fork's test from the old CubicSender, moved to the sender that
// replaced it. Upstream removed the unused Cubic code and renamed the sender to
// renoSender, but the fix it pins is the same one-line reordering.
func TestRenoACKOnlyDoesNotConsumePacer(t *testing.T) {
	sender := NewRenoSender(utils.NewRTTStats(), 1200, nil)
	now := monotime.Now()
	initialBudget := sender.pacer.budgetAtLastSent

	sender.OnPacketSent(now, 1, 1200, false)
	if !sender.pacer.lastSentTime.IsZero() {
		t.Fatal("ACK-only packet updated the pacer's last-sent time")
	}
	if sender.pacer.budgetAtLastSent != initialBudget {
		t.Fatalf("ACK-only packet consumed pacing budget: %d -> %d", initialBudget, sender.pacer.budgetAtLastSent)
	}
	if sender.largestSentPacketNumber != protocol.InvalidPacketNumber {
		t.Fatalf("ACK-only packet advanced largestSentPacketNumber to %d", sender.largestSentPacketNumber)
	}

	sender.OnPacketSent(now, 2, 1200, true)
	if sender.pacer.lastSentTime.IsZero() {
		t.Fatal("retransmittable packet did not update the pacer's last-sent time")
	}
	if sender.largestSentPacketNumber != protocol.PacketNumber(2) {
		t.Fatalf("largestSentPacketNumber = %d, want 2", sender.largestSentPacketNumber)
	}
}
