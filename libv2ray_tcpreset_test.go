package libv2ray

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	v2net "github.com/GFW-knocker/Xray-core/common/net"
	v2internet "github.com/GFW-knocker/Xray-core/transport/internet"
	"golang.org/x/sys/unix"
)

// The core refuses tcpReset for a local server, so here it always fails: strict has
// to fail with it, and the rest has to get a usual, protected connection.
func TestProtectedDialerTCPResetFallback(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	dest := v2net.TCPDestination(v2net.ParseAddress("127.0.0.1"), v2net.Port(ln.Addr().(*net.TCPAddr).Port))

	for _, prepared := range []bool{false, true} {
		p := &countingProtect{}
		d := NewPreotectedDialer(p)
		if prepared {
			d.PrepareDomain(dest.NetAddr(), nil, false)
		}
		for _, strict := range []bool{false, true} {
			before := p.n.Load()
			conn, err := d.Dial(context.Background(), nil, dest, &v2internet.SocketConfig{
				TcpReset: &v2internet.TcpReset{Method: v2internet.ResetTTL, KeepAlive: 5, Strict: strict}})
			if strict {
				if err == nil || !strings.Contains(err.Error(), "tcpReset") {
					t.Errorf("prepared=%v strict: %v", prepared, err)
				}
				if conn != nil {
					t.Errorf("prepared=%v strict: got a connection", prepared)
				}
				continue
			}
			if err != nil {
				t.Fatalf("prepared=%v: %v", prepared, err)
			}
			conn.Write([]byte("hi"))
			if got := readWithTimeout(t, conn, 5*time.Second); string(got) != "hi" {
				t.Errorf("prepared=%v: read %q", prepared, got)
			}
			conn.Close()
			if n := p.n.Load() - before; n != 2 { // the check, and the connection
				t.Errorf("prepared=%v: Protect was called %d times", prepared, n)
			}
		}
	}
}

// boundProtect stands in for a VPN that takes the unprotected connections: a
// protected socket leaves from another address.
type boundProtect struct{}

func (boundProtect) Protect(fd int) bool {
	return unix.Bind(fd, &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 2}}) == nil
}

func TestTCPResetStaysOutOfVPN(t *testing.T) {
	server := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}
	if err := NewPreotectedDialer(&countingProtect{}).checkUnprotected(server); err != nil {
		t.Errorf("without a VPN: %v", err)
	}
	if err := NewPreotectedDialer(boundProtect{}).checkUnprotected(server); err == nil || !strings.Contains(err.Error(), "VPN") {
		t.Errorf("inside the VPN: %v", err)
	}
	if err := NewPreotectedDialer(refuseProtect{}).checkUnprotected(server); err == nil {
		t.Error("no error when Protect fails")
	}
}

// From the JSON to the dialer.
func TestTCPResetFromConfig(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	defer srv.Close()
	useProtectedDialer(t, &countingProtect{})
	config := func(strict string) string {
		return `{"log":{"loglevel":"error"},"outbounds":[{"protocol":"freedom","streamSettings":{"sockopt":{"tcpReset":{"method":"ttl","strict":` + strict + `}}}}]}`
	}
	if ms, err := MeasureOutboundDelay(config("false"), srv.URL); err != nil {
		t.Errorf("not strict: %d, %v", ms, err)
	}
	if ms, err := MeasureOutboundDelay(config("true"), srv.URL); err == nil {
		t.Errorf("strict: %d, no error, so tcpReset was ignored", ms)
	}
}
