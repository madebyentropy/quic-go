package utils

import "sync/atomic"

// ConnectionStats stores stats for the connection. See the public
// ConnectionStats struct in connection.go for more information
type ConnectionStats struct {
	CongestionWindow atomic.Uint64

	BytesInFlight   FlightSize
	BytesSent       atomic.Uint64
	PacketsSent     atomic.Uint64
	BytesReceived   atomic.Uint64
	PacketsReceived atomic.Uint64
	BytesLost       atomic.Int64
	PacketsLost     atomic.Int64
}

// FlightSize publishes the latest recovery measurement to Path.Stats.
// Only the connection loop writes it. A batch of packets only needs one
// atomic store, even when every packet changes the congestion controller's
// count.
type FlightSize struct {
	visible  atomic.Uint64
	pending  uint64
	batching bool
}

func (f *FlightSize) Load() uint64 { return f.visible.Load() }

func (f *FlightSize) Store(n uint64) {
	if f.batching {
		f.pending = n
		return
	}
	f.visible.Store(n)
}

func (f *FlightSize) BeginBatch() {
	f.pending = f.visible.Load()
	f.batching = true
}

func (f *FlightSize) EndBatch() {
	f.batching = false
	f.visible.Store(f.pending)
}
