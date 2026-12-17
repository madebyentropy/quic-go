package wire

import (
	"encoding/hex"
	"math"
	"testing"
	"time"

	"github.com/madebyentropy/quic-go/internal/protocol"
	"github.com/madebyentropy/quic-go/internal/qerr"
	"github.com/madebyentropy/quic-go/quicvarint"

	"github.com/stretchr/testify/require"
)

func readPathFrame(p *FrameParser, b []byte) (Frame, int, error) {
	typ, n, err := p.ParseType(b, protocol.Encryption1RTT)
	if err != nil {
		return nil, 0, err
	}
	var f Frame
	var l int
	if typ.IsAckFrameType() {
		f, l, err = p.ParseAckFrame(typ, b[n:], protocol.Encryption1RTT, protocol.Version1)
	} else {
		f, l, err = p.ParseLessCommonFrame(typ, b[n:], protocol.Version1)
	}
	return f, n + l, err
}

// Literal RFC 10069 encodings, independent of the encoder and type constants.
func TestMultipathFrames(t *testing.T) {
	for _, tc := range []struct {
		hex   string
		frame Frame
	}{
		{"3e0007000002", &AckFrame{HasPathID: true, AckRanges: []AckRange{{Smallest: 5, Largest: 7}}}},
		{"3f4040090101020100030405", &AckFrame{
			HasPathID: true, PathID: 64, DelayTime: 8 * time.Microsecond,
			AckRanges: []AckRange{{Smallest: 7, Largest: 9}, {Smallest: 4, Largest: 4}},
			ECT0:      3, ECT1: 4, ECNCE: 5,
		}},
		{"7e75017e76", &PathAbandonFrame{PathID: 1, ErrorCode: 0x3e76}},
		{"7e7602ffffffffffffffff", &PathStatusFrame{PathID: 2, SequenceNumber: quicvarint.Max, Backup: true}},
		{"7e770100", &PathStatusFrame{PathID: 1}},
		{"7e7802040302abcd000102030405060708090a0b0c0d0e0f", &PathNewConnectionIDFrame{
			PathID: 2,
			NewConnectionIDFrame: NewConnectionIDFrame{
				SequenceNumber: 4, RetirePriorTo: 3, ConnectionID: protocol.ParseConnectionID([]byte{0xab, 0xcd}),
				StatelessResetToken: protocol.StatelessResetToken{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
			},
		}},
		{"7e79004040", &PathRetireConnectionIDFrame{SequenceNumber: 64}},
		{"7e7ac0000000ffffffff", &MaxPathIDFrame{MaxPathID: math.MaxUint32}},
		{"7e7b80004000", &PathsBlockedFrame{MaxPathID: 16384}},
		{"7e7c0103", &PathCIDsBlockedFrame{PathID: 1, NextSequenceNumber: 3}},
	} {
		t.Run(tc.hex, func(t *testing.T) {
			b, err := hex.DecodeString(tc.hex)
			require.NoError(t, err)
			p := NewFrameParser(false, false, false)
			p.SetAckDelayExponent(3)
			typ, _, err := quicvarint.Parse(b)
			require.NoError(t, err)
			_, _, err = p.ParseType(b, protocol.Encryption1RTT)
			require.ErrorIs(t, err, &qerr.TransportError{ErrorCode: qerr.FrameEncodingError, FrameType: typ})
			_, _, err = p.ParseType(b, protocol.Encryption0RTT)
			require.ErrorIs(t, err, &qerr.TransportError{ErrorCode: qerr.ProtocolViolation, FrameType: typ})
			p.EnableMultipath(math.MaxUint32, 0)
			for _, level := range []protocol.EncryptionLevel{protocol.EncryptionInitial, protocol.EncryptionHandshake, protocol.Encryption0RTT} {
				_, _, err := p.ParseType(b, level)
				require.ErrorIs(t, err, &qerr.TransportError{ErrorCode: qerr.ProtocolViolation, FrameType: typ})
			}
			for i := range b {
				_, _, err := readPathFrame(p, b[:i])
				require.Error(t, err, "truncated at byte %d", i)
			}
			f, n, err := readPathFrame(p, append(b, 1)) // next PING must remain unread
			require.NoError(t, err)
			require.Equal(t, len(b), n)
			require.Equal(t, tc.frame, f)
			require.EqualValues(t, n, f.Length(protocol.Version1))
			got, err := f.Append([]byte{1}, protocol.Version1)
			require.NoError(t, err)
			require.Equal(t, append([]byte{1}, b...), got)
		})
	}
}

func TestPathFrameLimits(t *testing.T) {
	p := NewFrameParser(false, false, false)
	p.EnableMultipath(1, 4)
	for _, test := range []struct {
		hex  string
		code qerr.TransportErrorCode
	}{
		{"3e0201000000", qerr.ProtocolViolation}, // ACK above our limit
		{"7e7b02", qerr.ProtocolViolation},
		{"7e7c0200", qerr.ProtocolViolation},
		{"7e7a03", qerr.ProtocolViolation},               // lower than peer's initial limit
		{"7e7ac000000100000000", qerr.ProtocolViolation}, // 2^32
		{"7e7701c0", qerr.FrameEncodingError},
		{"7e7801010201aa000102030405060708090a0b0c0d0e0f", qerr.FrameEncodingError},
		{"7e7801010000000102030405060708090a0b0c0d0e0f", qerr.FrameEncodingError},
		{"3e0001000002", qerr.FrameEncodingError},  // invalid first ACK range
		{"403e0001000000", qerr.ProtocolViolation}, // non-minimal frame type
	} {
		b, err := hex.DecodeString(test.hex)
		require.NoError(t, err)
		typ, _, err := quicvarint.Parse(b)
		require.NoError(t, err)
		_, _, err = readPathFrame(p, b)
		require.ErrorIs(t, err, &qerr.TransportError{ErrorCode: test.code, FrameType: typ}, test.hex)
	}
	// Peer credit can exceed ours but must not silently increase ours.
	_, _, err := readPathFrame(p, []byte{0x7e, 0x7a, 5})
	require.NoError(t, err)
	_, _, err = readPathFrame(p, []byte{0x7e, 0x75, 2, 0})
	require.ErrorIs(t, err, &qerr.TransportError{ErrorCode: qerr.ProtocolViolation, FrameType: 0x3e75})
	p.RaiseMaxPathID(2)
	p.RaiseMaxPathID(1)
	_, _, err = readPathFrame(p, []byte{0x7e, 0x75, 2, 0})
	require.NoError(t, err)
}

func TestPathAckBudgetAndReuse(t *testing.T) {
	p := NewFrameParser(false, false, false)
	p.EnableMultipath(math.MaxUint32, 0)
	b := []byte{0x3f, 0xc0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 9, 0, 1, 2, 1, 0, 3, 4, 5}
	f, _, err := readPathFrame(p, b)
	require.NoError(t, err)
	ack := f.(*AckFrame)
	ack.Truncate(protocol.ByteCount(len(b)-1), protocol.Version1)
	require.Len(t, ack.AckRanges, 1)
	require.EqualValues(t, len(b)-2, ack.Length(protocol.Version1))
	// A regular ACK after a PATH_ACK always refers to path 0.
	f, _, err = readPathFrame(p, []byte{2, 4, 0, 0, 0})
	require.NoError(t, err)
	require.Equal(t, &AckFrame{AckRanges: []AckRange{{Smallest: 4, Largest: 4}}}, f)
}
