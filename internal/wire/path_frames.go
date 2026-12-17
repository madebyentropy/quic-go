package wire

import (
	"errors"
	"math"

	"github.com/madebyentropy/quic-go/internal/protocol"
	"github.com/madebyentropy/quic-go/internal/qerr"
	"github.com/madebyentropy/quic-go/quicvarint"
)

// RFC 10069, Sections 4.2–4.7. Each control frame starts with a path ID
// or path limit. Sequence numbers are independent 62-bit integers.
type PathAbandonFrame struct {
	PathID    protocol.PathID
	ErrorCode uint64
}

type PathStatusFrame struct {
	PathID         protocol.PathID
	SequenceNumber uint64
	Backup         bool
}

type PathNewConnectionIDFrame struct {
	PathID protocol.PathID
	NewConnectionIDFrame
}

type PathRetireConnectionIDFrame struct {
	PathID         protocol.PathID
	SequenceNumber uint64
}

type MaxPathIDFrame struct {
	MaxPathID protocol.PathID
}

type PathsBlockedFrame struct {
	MaxPathID protocol.PathID
}

type PathCIDsBlockedFrame struct {
	PathID             protocol.PathID
	NextSequenceNumber uint64
}

func pathEncodingError(typ FrameType, err error) error {
	return &qerr.TransportError{
		ErrorCode:    qerr.FrameEncodingError,
		FrameType:    uint64(typ),
		ErrorMessage: replaceUnexpectedEOF(err).Error(),
	}
}

func (p *FrameParser) parsePathID(typ FrameType, b []byte) (protocol.PathID, int, error) {
	id, n, err := quicvarint.Parse(b)
	if err != nil {
		return 0, 0, pathEncodingError(typ, err)
	}
	// MAX_PATH_ID advertises the peer's limit, not an ID we issued.
	// An older update can be reordered but cannot precede the initial limit.
	if typ == FrameTypeMaxPathID {
		if id > math.MaxUint32 || id < uint64(p.peerInitialMaxPathID) {
			return 0, 0, &qerr.TransportError{ErrorCode: qerr.ProtocolViolation, FrameType: uint64(typ), ErrorMessage: "invalid maximum path ID"}
		}
	} else if id > uint64(p.localMaxPathID) {
		return 0, 0, &qerr.TransportError{ErrorCode: qerr.ProtocolViolation, FrameType: uint64(typ), ErrorMessage: "path ID exceeds advertised maximum"}
	}
	return protocol.PathID(id), n, nil
}

func (p *FrameParser) parsePathFrame(typ FrameType, b []byte, v protocol.Version) (Frame, int, error) {
	id, n, err := p.parsePathID(typ, b)
	if err != nil {
		return nil, 0, err
	}
	b = b[n:]
	//nolint:exhaustive // The remaining path frames contain one more varint.
	switch typ {
	case FrameTypeMaxPathID:
		return &MaxPathIDFrame{MaxPathID: id}, n, nil
	case FrameTypePathsBlocked:
		return &PathsBlockedFrame{MaxPathID: id}, n, nil
	case FrameTypePathNewConnectionID:
		cid, l, err := parseNewConnectionIDFrame(b, v)
		if err != nil {
			return nil, 0, pathEncodingError(typ, err)
		}
		return &PathNewConnectionIDFrame{PathID: id, NewConnectionIDFrame: *cid}, n + l, nil
	}
	value, l, err := quicvarint.Parse(b)
	if err != nil {
		return nil, 0, pathEncodingError(typ, err)
	}
	//nolint:exhaustive // Only the two-varint path frames reach here.
	switch typ {
	case FrameTypePathAbandon:
		return &PathAbandonFrame{PathID: id, ErrorCode: value}, n + l, nil
	case FrameTypePathStatusBackup, FrameTypePathStatusAvailable:
		return &PathStatusFrame{PathID: id, SequenceNumber: value, Backup: typ == FrameTypePathStatusBackup}, n + l, nil
	case FrameTypePathRetireConnectionID:
		return &PathRetireConnectionIDFrame{PathID: id, SequenceNumber: value}, n + l, nil
	case FrameTypePathCIDsBlocked:
		return &PathCIDsBlockedFrame{PathID: id, NextSequenceNumber: value}, n + l, nil
	default:
		return nil, 0, pathEncodingError(typ, errUnknownFrameType)
	}
}

func appendPathHeader(b []byte, typ FrameType, id protocol.PathID) []byte {
	b = quicvarint.Append(b, uint64(typ))
	return quicvarint.Append(b, uint64(id))
}

func pathHeaderLen(id protocol.PathID) protocol.ByteCount {
	// The control frame type always occupies two bytes. PATH_ACK uses one.
	return protocol.ByteCount(2 + quicvarint.Len(uint64(id)))
}

func (f *PathAbandonFrame) Append(b []byte, _ protocol.Version) ([]byte, error) {
	return quicvarint.Append(appendPathHeader(b, FrameTypePathAbandon, f.PathID), f.ErrorCode), nil
}

func (f *PathAbandonFrame) Length(protocol.Version) protocol.ByteCount {
	return pathHeaderLen(f.PathID) + protocol.ByteCount(quicvarint.Len(f.ErrorCode))
}

func (f *PathStatusFrame) Append(b []byte, _ protocol.Version) ([]byte, error) {
	typ := FrameTypePathStatusAvailable
	if f.Backup {
		typ = FrameTypePathStatusBackup
	}
	return quicvarint.Append(appendPathHeader(b, typ, f.PathID), f.SequenceNumber), nil
}

func (f *PathStatusFrame) Length(protocol.Version) protocol.ByteCount {
	return pathHeaderLen(f.PathID) + protocol.ByteCount(quicvarint.Len(f.SequenceNumber))
}

func (f *PathNewConnectionIDFrame) Append(b []byte, _ protocol.Version) ([]byte, error) {
	if f.ConnectionID.Len() == 0 || f.RetirePriorTo > f.SequenceNumber {
		return nil, errors.New("invalid PATH_NEW_CONNECTION_ID")
	}
	return f.appendBody(appendPathHeader(b, FrameTypePathNewConnectionID, f.PathID))
}

func (f *PathNewConnectionIDFrame) Length(v protocol.Version) protocol.ByteCount {
	return pathHeaderLen(f.PathID) + f.NewConnectionIDFrame.Length(v) - 1
}

func (f *PathRetireConnectionIDFrame) Append(b []byte, _ protocol.Version) ([]byte, error) {
	return quicvarint.Append(appendPathHeader(b, FrameTypePathRetireConnectionID, f.PathID), f.SequenceNumber), nil
}

func (f *PathRetireConnectionIDFrame) Length(protocol.Version) protocol.ByteCount {
	return pathHeaderLen(f.PathID) + protocol.ByteCount(quicvarint.Len(f.SequenceNumber))
}

func (f *MaxPathIDFrame) Append(b []byte, _ protocol.Version) ([]byte, error) {
	return appendPathHeader(b, FrameTypeMaxPathID, f.MaxPathID), nil
}

func (f *MaxPathIDFrame) Length(protocol.Version) protocol.ByteCount {
	return pathHeaderLen(f.MaxPathID)
}

func (f *PathsBlockedFrame) Append(b []byte, _ protocol.Version) ([]byte, error) {
	return appendPathHeader(b, FrameTypePathsBlocked, f.MaxPathID), nil
}

func (f *PathsBlockedFrame) Length(protocol.Version) protocol.ByteCount {
	return pathHeaderLen(f.MaxPathID)
}

func (f *PathCIDsBlockedFrame) Append(b []byte, _ protocol.Version) ([]byte, error) {
	return quicvarint.Append(appendPathHeader(b, FrameTypePathCIDsBlocked, f.PathID), f.NextSequenceNumber), nil
}

func (f *PathCIDsBlockedFrame) Length(protocol.Version) protocol.ByteCount {
	return pathHeaderLen(f.PathID) + protocol.ByteCount(quicvarint.Len(f.NextSequenceNumber))
}
