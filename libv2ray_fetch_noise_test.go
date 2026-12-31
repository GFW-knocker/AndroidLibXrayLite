package libv2ray

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"
)

// sendNoise runs one burst and returns the datagrams in the order they arrived.
func sendNoise(t *testing.T, o *transportOptions, want int) [][]byte {
	t.Helper()
	n, err := o.noiseConfig()
	if err != nil {
		t.Fatal(err)
	}
	listen := func() *net.UDPConn {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	from, to := listen(), listen()
	if err := n.send(context.Background(), from, to.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatal(err)
	}
	var got [][]byte
	buf := make([]byte, 2048)
	for {
		wait := 2 * time.Second
		if len(got) == want {
			wait = 50 * time.Millisecond // is there one too many?
		}
		to.SetReadDeadline(time.Now().Add(wait))
		size, err := to.Read(buf)
		if err != nil {
			break
		}
		got = append(got, bytes.Clone(buf[:size]))
	}
	if len(got) != want {
		t.Fatalf("%d datagrams, want %d", len(got), want)
	}
	return got
}

// The payload size must not touch the presets that are whole messages, and no
// datagram may be sent twice.
func TestNoiseWholeMessages(t *testing.T) {
	for _, c := range []struct {
		preset   string
		min, max int
		valid    func(p []byte) bool
	}{
		{"stun", 96, 96, func(p []byte) bool {
			return bytes.Equal(p[:8], []byte{0, 1, 0, 76, 0x21, 0x12, 0xA4, 0x42})
		}},
		{"sip", 200, 500, func(p []byte) bool {
			return bytes.HasPrefix(p, []byte("OPTIONS sip:")) && bytes.HasSuffix(p, []byte("\r\n\r\n"))
		}},
		{"rtp", 172, 172, func(p []byte) bool { return p[0] == 0x80 && p[1] == 0 }},
		{"srtp", 90, 150, func(p []byte) bool { return p[0] == 0x90 && p[1] == 111 }},
	} {
		t.Run(c.preset, func(t *testing.T) {
			got := sendNoise(t, &transportOptions{WNoise: " " + strings.ToUpper(c.preset), WNoiseCount: "6", WNoiseDelay: "0", WPayloadSize: "100"}, 6)
			for i, p := range got {
				if len(p) < c.min || len(p) > c.max || !c.valid(p) {
					t.Errorf("datagram %d, %d bytes: %q", i, len(p), p)
				}
				for _, q := range got[:i] {
					if bytes.Equal(p, q) {
						t.Errorf("datagram %d was sent before", i)
					}
				}
			}
		})
	}
}

// A stream is numbered, has at least 3 packets, and is a new one in each burst.
func TestNoiseStreams(t *testing.T) {
	for preset, step := range map[string]uint32{"rtp": 160, "srtp": 960} {
		t.Run(preset, func(t *testing.T) {
			var sources [2][]byte
			for i, c := range []struct {
				count string
				want  int
			}{{"1", 3}, {"5", 5}} {
				got := sendNoise(t, &transportOptions{WNoise: preset, WNoiseCount: c.count, WNoiseDelay: "0"}, c.want)
				for k := 1; k < len(got); k++ {
					a, b := got[k-1], got[k]
					if binary.BigEndian.Uint16(b[2:]) != binary.BigEndian.Uint16(a[2:])+1 ||
						binary.BigEndian.Uint32(b[4:]) != binary.BigEndian.Uint32(a[4:])+step ||
						!bytes.Equal(a[8:12], b[8:12]) {
						t.Errorf("% x does not follow % x", b[:12], a[:12])
					}
				}
				sources[i] = got[0][8:12]
			}
			if bytes.Equal(sources[0], sources[1]) {
				t.Error("two bursts of the same stream")
			}
		})
	}
}

func TestNoiseUnknownNameListsPresets(t *testing.T) {
	for _, name := range []string{"stunn", "turn"} {
		_, err := (&transportOptions{WNoise: name}).noiseConfig()
		if err == nil || !strings.Contains(err.Error(), `"srtp"`) {
			t.Errorf("wnoise %q: %v", name, err)
		}
	}
}
