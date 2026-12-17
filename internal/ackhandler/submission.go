package ackhandler

import (
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go/internal/monotime"
)

// PacketPath is a transport-local identity. Equal slots on different
// installations or bindings do not refer to the same path.
type PacketPath struct {
	Slot, Revision, Epoch uint64
}

// PacketSubmission is shared by the sent history and physical writers.
// It never points back to a pooled packet, its frames, or the connection.
// An ACK, migration or loss can therefore retire history before Finish.
type PacketSubmission struct {
	path      PacketPath
	finished  atomic.Int64
	submitted atomic.Uint32
	remaining atomic.Int32
	started   bool // accessed only by the batch producer
}

// Start assigns the physical path and number of fragments before the
// first fragment can leave the producer.
func (s *PacketSubmission) Start(path PacketPath, fragments int) {
	if s.started || fragments < 1 || fragments > 65535 {
		panic("invalid packet submission")
	}
	s.started = true
	s.path = path
	s.remaining.Store(int32(fragments))
}

// Finish reports the original packet bytes in one fully submitted
// fragment, or zero for a rejected or incomplete fragment.
func (s *PacketSubmission) Finish(n uint16) {
	s.submitted.Add(uint32(n))
	switch left := s.remaining.Add(-1); {
	case left == 0:
		s.finished.Store(int64(monotime.Now()))
	case left < 0:
		panic("duplicate packet completion")
	}
}

// DiscardUnstarted closes the suffix not taken by a batch writer.
func (s *PacketSubmission) DiscardUnstarted() {
	if !s.started {
		s.Start(PacketPath{}, 1)
		s.Finish(0)
	}
}

// Result returns a zero time until every fragment has finished. A complete
// local submission is not evidence that the peer received the packet.
func (s *PacketSubmission) Result() (PacketPath, uint32, time.Time) {
	t := monotime.Time(s.finished.Load())
	if t.IsZero() {
		return PacketPath{}, 0, time.Time{}
	}
	return s.path, s.submitted.Load(), t.ToTime()
}
