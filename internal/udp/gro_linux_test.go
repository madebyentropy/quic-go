package udp

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"

	"github.com/madebyentropy/quic-go/internal/protocol"

	"github.com/stretchr/testify/require"
)

func TestGROSplitDatagrams(t *testing.T) {
	// Exercise coalescing even if the kernel doesn't merge our loopback
	// packets. The third message has a short tail and spans two reads.
	oob := make([]byte, unix.CmsgSpace(4))
	hdr := (*unix.Cmsghdr)(unsafe.Pointer(&oob[0]))
	hdr.Level, hdr.Type = unix.IPPROTO_UDP, unix.UDP_GRO
	hdr.SetLen(unix.CmsgLen(4))
	binary.NativeEndian.PutUint32(oob[unix.CmsgLen(0):], 3)
	b := groBatch{n: 4}
	for i, data := range []string{"truncated", "missing control", "aaabbbcc", "end"} {
		b.msgs[i] = ipv4.Message{
			Buffers: [][]byte{[]byte(data)}, N: len(data),
			Addr: &net.UDPAddr{Port: 1000 + i},
		}
	}
	b.msgs[0].Flags = unix.MSG_TRUNC
	b.msgs[1].Flags = unix.MSG_CTRUNC
	b.msgs[2].OOB, b.msgs[2].NN = oob, len(oob)
	var dst [4]ipv4.Message
	for i := range dst {
		dst[i].Buffers = [][]byte{make([]byte, 32)}
		dst[i].OOB = make([]byte, oobBufferSize)
	}
	for _, batch := range [][]ipv4.Message{dst[:2], dst[2:]} {
		n, err := b.ReadBatch(batch, 0)
		require.NoError(t, err)
		require.Equal(t, 2, n)
	}
	clear(b.msgs[2].Buffers[0])
	for i, want := range []string{"aaa", "bbb", "cc", "end"} {
		m := dst[i]
		require.Equal(t, want, string(m.Buffers[0][:m.N]))
		if i < 3 {
			require.Equal(t, 1002, m.Addr.(*net.UDPAddr).Port)
			require.Equal(t, oob, m.OOB[:m.NN])
		} else {
			require.Equal(t, 1003, m.Addr.(*net.UDPAddr).Port)
			require.Zero(t, m.NN)
		}
	}
}

func TestGROSkipsCustomBatchReader(t *testing.T) {
	c := &mockBatchConn{UDPConn: newUDPConnLocalhost(t), t: t, numMsgRead: 1}
	conn, err := Wrap(c)
	require.NoError(t, err)
	require.Nil(t, EnableGRO(conn))
	p, err := conn.ReadPacket()
	require.NoError(t, err)
	defer p.Buffer.Release()
	require.Equal(t, "message 0", string(p.Data))
}

func TestGROAcrossBatches(t *testing.T) {
	for _, addr := range []string{"127.0.0.1", "::1"} {
		t.Run(addr, func(t *testing.T) {
			testGROAcrossBatches(t, netip.MustParseAddr(addr))
		})
	}
}

func testGROAcrossBatches(t *testing.T, ip netip.Addr) {
	server, client := listenUDP(t, "udp", nil), listenUDP(t, "udp", ip.AsSlice())
	if !client.Capabilities().GSO || !client.Capabilities().ECN {
		t.Skip("UDP offload or ECN unavailable")
	}
	addr := &net.UDPAddr{IP: ip.AsSlice(), Port: server.LocalAddr().(*net.UDPAddr).Port}
	restore := EnableGRO(server)
	if restore == nil {
		t.Skip("UDP offload unavailable")
	}
	defer restore()
	require.NoError(t, server.SetReadDeadline(time.Now().Add(time.Second)))
	const size = 1200
	var data []byte
	for i := range 17 {
		data = append(data, bytes.Repeat([]byte{byte(i)}, size)...)
	}
	data = append(data, "tail"...)
	_, err := client.WritePacket(data, addr, nil, size, protocol.ECT1)
	require.NoError(t, err)
	_, err = client.WritePacket([]byte("next"), addr, nil, 0, protocol.ECT0)
	require.NoError(t, err)
	var packets []Packet
	for range 19 {
		p, err := server.ReadPacket()
		require.NoError(t, err)
		packets = append(packets, p)
	}
	for i, p := range packets {
		require.Equal(t, client.LocalAddr().String(), p.RemoteAddr.String())
		require.Equal(t, ip, p.Info.Addr)
		require.NotZero(t, p.Info.IfIndex)
		if i == 18 {
			require.Equal(t, protocol.ECT0, p.ECN)
			require.Equal(t, "next", string(p.Data))
		} else {
			require.Equal(t, protocol.ECT1, p.ECN)
			require.Equal(t, data[i*size:min(len(data), (i+1)*size)], p.Data)
		}
		p.Buffer.Release()
	}
}

func TestGROBorrowedSocket(t *testing.T) {
	c := listenUDP(t, "udp4", net.IPv4(127, 0, 0, 1))
	raw, err := c.(*oobConn).SyscallConn()
	require.NoError(t, err)
	get := func() (v int) {
		require.NoError(t, raw.Control(func(fd uintptr) {
			v, err = unix.GetsockoptInt(int(fd), unix.IPPROTO_UDP, unix.UDP_GRO)
		}))
		require.NoError(t, err)
		return v
	}
	t.Setenv("QUIC_GO_DISABLE_GRO", "false")
	restore := EnableGRO(c)
	if restore == nil {
		t.Skip("UDP offload unavailable")
	}
	require.Equal(t, 1, get())
	restore()
	require.Zero(t, get())
	t.Setenv("QUIC_GO_DISABLE_GRO", "true")
	require.Nil(t, EnableGRO(c))
	require.Zero(t, get())
	// A socket that the caller configured already needs splitting even
	// when quic-go is asked not to enable the option itself.
	require.NoError(t, raw.Control(func(fd uintptr) {
		err = unix.SetsockoptInt(int(fd), unix.IPPROTO_UDP, unix.UDP_GRO, 1)
	}))
	require.NoError(t, err)
	restore = EnableGRO(c)
	require.NotNil(t, restore)
	restore()
	require.Equal(t, 1, get())
}
