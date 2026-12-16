package quic

import (
	"bytes"
	"io"
	"testing"

	"github.com/quic-go/quic-go/internal/handshake"
	"github.com/quic-go/quic-go/internal/monotime"
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/wire"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

type testPacketOwner struct {
	data     []byte
	releases int
}

func (o *testPacketOwner) Release() {
	o.releases++
	clear(o.data)
}

func ownedShortHeader(t *testing.T, tc *testConnection) OwnedPacket {
	t.Helper()
	b, err := wire.AppendShortHeader(nil, tc.srcConnID, 42, protocol.PacketNumberLen2, protocol.KeyPhaseOne)
	require.NoError(t, err)
	return OwnedPacket{Data: b, RemoteAddr: tc.remoteAddr, Owner: &testPacketOwner{data: b}}
}

func ownedTransport(tc *testConnection) *Transport {
	return &Transport{
		connIDLen: tc.srcConnID.Len(),
		handlers:  map[protocol.ConnectionID]packetHandler{tc.srcConnID: tc.conn},
	}
}

func TestOwnedPacketUnpack(t *testing.T) {
	for _, mode := range []string{"success", "drop", "fatal", "early"} {
		t.Run(mode, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			unpacker := NewMockUnpacker(ctrl)
			opts := []testConnectionOpt{connectionOptUnpacker(unpacker)}
			if mode != "early" {
				opts = append(opts, connectionOptHandshakeConfirmed())
			}
			tc := newServerTestConnection(t, ctrl, nil, false, opts...)
			tr := ownedTransport(tc)
			packet := ownedShortHeader(t, tc)
			owner := packet.Owner.(*testPacketOwner)
			original := bytes.Clone(packet.Data)
			tr.ReadOwnedPackets = func(dst []OwnedPacket) (int, error) {
				dst[0] = packet
				return 1, io.EOF
			}
			require.ErrorIs(t, tr.readOwnedBatch(make([]OwnedPacket, 8)), io.EOF)
			require.Zero(t, owner.releases)
			unpacker.EXPECT().UnpackShortHeader(gomock.Any(), gomock.Any()).DoAndReturn(
				func(_ monotime.Time, data []byte) (protocol.PacketNumber, protocol.PacketNumberLen, protocol.KeyPhaseBit, []byte, error) {
					require.Equal(t, original, data)
					if mode == "early" {
						require.Equal(t, 1, owner.releases)
						require.NotSame(t, &packet.Data[0], &data[0])
						return 0, 0, 0, nil, handshake.ErrKeysNotYetAvailable
					}
					require.Same(t, &packet.Data[0], &data[0])
					require.Zero(t, owner.releases)
					switch mode {
					case "drop":
						return 0, 0, 0, nil, handshake.ErrDecryptionFailed
					case "fatal":
						return 0, 0, 0, nil, wire.ErrInvalidReservedBits
					default:
						return 42, protocol.PacketNumberLen2, protocol.KeyPhaseOne, []byte{1}, nil
					}
				})
			processed, err := tc.conn.handlePackets()
			require.Equal(t, mode == "success", processed)
			require.Equal(t, mode == "fatal", err != nil)
			require.Equal(t, 1, owner.releases)
			if mode == "early" {
				require.Len(t, tc.conn.undecryptablePackets, 1)
				queued := tc.conn.undecryptablePackets[0]
				require.Nil(t, queued.owner)
				require.Equal(t, original, queued.data)
				queued.buffer.Release()
			}
		})
	}
}

func TestOwnedPacketShutdown(t *testing.T) {
	tc := newServerTestConnection(t, nil, nil, false)
	tr := ownedTransport(tc)
	var owners []*testPacketOwner
	for range protocol.MaxConnUnprocessedPackets + 1 {
		p := ownedShortHeader(t, tc)
		owners = append(owners, p.Owner.(*testPacketOwner))
		tr.handleOwnedPacket(p)
	}
	require.Zero(t, owners[0].releases)
	require.Equal(t, 1, owners[len(owners)-1].releases)
	tc.conn.receivedPackets.SwapActive(&pathReceiver{Conn: tc.conn.Conn, id: 1})
	tc.conn.receivedPackets.Clear()
	for _, o := range owners {
		require.Equal(t, 1, o.releases)
	}
	late := ownedShortHeader(t, tc)
	tr.handleOwnedPacket(late)
	require.Equal(t, 1, late.Owner.(*testPacketOwner).releases)
	require.True(t, tc.conn.receivedPackets.Empty())
}

func TestOwnedPacketLongHeaderAndInvalidBatch(t *testing.T) {
	tc := newServerTestConnection(t, nil, nil, false)
	tr := ownedTransport(tc)
	long := getPacket(t, tc.srcConnID)
	want := bytes.Clone(long)
	first, second := &testPacketOwner{data: long}, &testPacketOwner{}
	tr.ReadOwnedPackets = func(dst []OwnedPacket) (int, error) {
		dst[0] = OwnedPacket{Data: long, Owner: first, RemoteAddr: tc.remoteAddr}
		dst[1] = OwnedPacket{Owner: second}
		return 2, nil
	}
	require.ErrorIs(t, tr.readOwnedBatch(make([]OwnedPacket, 2)), errOwnedPacket)
	require.Equal(t, 1, first.releases)
	require.Equal(t, 1, second.releases)
	p, _, ok := tc.conn.receivedPackets.Pop()
	require.True(t, ok)
	require.Nil(t, p.owner)
	require.Equal(t, want, p.data)
	p.buffer.Release()
}
