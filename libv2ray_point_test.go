package libv2ray

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	v2net "github.com/GFW-knocker/Xray-core/common/net"
	v2core "github.com/GFW-knocker/Xray-core/core"
)

type pointSupport struct{ countingProtect }

func (*pointSupport) Setup(string) int             { return 0 }
func (*pointSupport) Prepare() int                 { return 0 }
func (*pointSupport) Shutdown() int                { return 0 }
func (*pointSupport) OnEmitStatus(int, string) int { return 0 }

// The app's own cycle: start, traffic through the socks inbound, read the
// counters, delay test beside it, stop, start again.
func TestV2RayPointRunAndStats(t *testing.T) {
	const size = 300_000
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/204" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Write(make([]byte, size))
	}))
	defer srv.Close()
	defer useProtectedDialer(t, &countingProtect{}) // restores the default dialer at the end

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	socks := ln.Addr().String()
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()

	s := &pointSupport{}
	p := NewV2RayPoint(s, false)
	if got := p.QueryStats("proxy", "downlink"); got != 0 {
		t.Errorf("QueryStats before the start = %d", got)
	}
	p.DomainName = strings.TrimPrefix(srv.URL, "http://")
	p.ConfigureFileContent = fmt.Sprintf(`{"log":{"loglevel":"warning"},"stats":{},
		"policy":{"system":{"statsOutboundUplink":true,"statsOutboundDownlink":true}},
		"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"socks"}],
		"outbounds":[{"protocol":"freedom","tag":"proxy"}]}`, port)
	get := func() error {
		client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
			Proxy:             http.ProxyURL(&url.URL{Scheme: "socks5", Host: socks}),
			DisableKeepAlives: true,
		}}
		resp, err := client.Get(srv.URL + "/")
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if n, err := io.Copy(io.Discard, resp.Body); n != size || err != nil {
			return fmt.Errorf("read %d bytes, %v", n, err)
		}
		return nil
	}

	for round := 1; round <= 2; round++ {
		if err := p.RunLoop(false); err != nil {
			t.Fatalf("round %d: RunLoop: %v", round, err)
		}
		if err := get(); err != nil {
			t.Errorf("round %d: %v", round, err)
		}
		// spliced bytes are only counted when the connection ends, so wait for them
		var got int64
		for end := time.Now().Add(5 * time.Second); got < size && time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
			got += p.QueryStats("proxy", "downlink")
		}
		if got < size {
			t.Errorf("round %d: downlink = %d, want at least %d", round, got, size)
		}
		if got := p.QueryStats("proxy", "downlink"); got != 0 {
			t.Errorf("round %d: downlink = %d right after it was read, want 0", round, got)
		}
		if got := p.QueryStats("nope", "downlink"); got != 0 {
			t.Errorf("round %d: unknown tag = %d", round, got)
		}
		if ms, err := p.MeasureDelay(srv.URL + "/204"); err != nil {
			t.Errorf("round %d: MeasureDelay = %d, %v", round, ms, err)
		}
		// a second core comes and goes; the running one must not notice
		if ms, err := MeasureOutboundDelay(p.ConfigureFileContent, srv.URL+"/204"); err != nil {
			t.Errorf("round %d: MeasureOutboundDelay = %d, %v", round, ms, err)
		}
		if err := get(); err != nil {
			t.Errorf("round %d, after the delay test: %v", round, err)
		}
		if err := p.StopLoop(); err != nil {
			t.Errorf("round %d: StopLoop: %v", round, err)
		}
	}
	if s.n.Load() == 0 {
		t.Error("nothing was dialed through ProtectedDialer")
	}
}

// Many connections opened at once must not disturb each other. They did when
// fdConn closed its fd twice: the second close hit whichever connection had been
// given the same number in between.
func TestProtectedDialerParallelTCP(t *testing.T) {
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
	useProtectedDialer(t, &countingProtect{})
	inst := startCore(t, `{"log":{"loglevel":"error"},"outbounds":[{"protocol":"freedom"}]}`)
	dest := v2net.TCPDestination(v2net.ParseAddress("127.0.0.1"), v2net.Port(ln.Addr().(*net.TCPAddr).Port))

	echo := func(msg string) error {
		c, err := v2core.Dial(context.Background(), inst, dest)
		if err != nil {
			return err
		}
		defer c.Close()
		stuck := time.AfterFunc(3*time.Second, func() { c.Close() })
		defer stuck.Stop()
		if _, err := c.Write([]byte(msg)); err != nil {
			return err
		}
		buf := make([]byte, len(msg))
		if _, err := io.ReadFull(c, buf); err != nil {
			return err
		}
		if string(buf) != msg {
			return fmt.Errorf("sent %q, got %q", msg, buf)
		}
		return nil
	}
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range 250 {
				if err := echo(fmt.Sprintf("connection %d-%04d", i, j)); err != nil {
					t.Errorf("connection %d-%d: %v", i, j, err)
					return
				}
			}
		}()
	}
	wg.Wait()
}

// Bodies long enough for QUIC to change its keys, which it first does after about
// 100 packets, in both directions and for both versions.
func TestFetchWebH3LargeBodies(t *testing.T) {
	s := startLocalServers(t)
	data := strings.Repeat("0123456789abcdef", 1<<16) // 1 MiB, echoed back
	for _, version := range []string{"v1", "v2"} {
		for _, parrot := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s-parrot=%v", version, parrot), func(t *testing.T) {
				raw, _ := json.Marshal(map[string]any{"url": s.h3URL + "/", "alpn": "h3", "quicVersion": version,
					"disableChromeParrot": !parrot, "allowInsecure": true, "serverName": testHost, "timeout": 8000, "data": data})
				r := FetchWeb(string(raw))
				if r.RespError != "" || !strings.Contains(r.RespBody, "body="+data+" ") {
					t.Fatalf("got %d bytes, err %q", len(r.RespBody), r.RespError)
				}
			})
		}
	}
}
