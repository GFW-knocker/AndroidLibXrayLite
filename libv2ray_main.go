package libv2ray

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	mobasset "golang.org/x/mobile/asset"

	"github.com/GFW-knocker/Xray-core/app/proxyman"
	v2net "github.com/GFW-knocker/Xray-core/common/net"
	"github.com/GFW-knocker/Xray-core/common/serial"
	v2filesystem "github.com/GFW-knocker/Xray-core/common/platform/filesystem"
	v2core "github.com/GFW-knocker/Xray-core/core"
	v2serial "github.com/GFW-knocker/Xray-core/infra/conf/serial"
	_ "github.com/GFW-knocker/Xray-core/main/distro/all"
	v2internet "github.com/GFW-knocker/Xray-core/transport/internet"

	v2applog "github.com/GFW-knocker/Xray-core/app/log"
	v2stats "github.com/GFW-knocker/Xray-core/app/stats"
	v2commlog "github.com/GFW-knocker/Xray-core/common/log"
)

const (
	v2Asset     = "xray.location.asset"
	xudpBaseKey = "xray.xudp.basekey"
)

/*
V2RayPoint V2Ray Point Server
This is territory of Go, so no getter and setters!
*/
type V2RayPoint struct {
	SupportSet   V2RayVPNServiceSupportsSet
	statsManager *v2stats.Instance

	dialer    *ProtectedDialer
	v2rayOP   sync.Mutex
	closeChan chan struct{}

	Vpoint    *v2core.Instance
	IsRunning bool

	DomainName           string
	ConfigureFileContent string
	AsyncResolve         bool
}

/*V2RayVPNServiceSupportsSet To support Android VPN mode*/
type V2RayVPNServiceSupportsSet interface {
	Setup(Conf string) int
	Prepare() int
	Shutdown() int
	Protect(int) bool
	OnEmitStatus(int, string) int
}

/*RunLoop Run V2Ray main loop
 */
func (v *V2RayPoint) RunLoop(prefIPv6 bool) (err error) {
	v.v2rayOP.Lock()
	defer v.v2rayOP.Unlock()
	//Construct Context

	if !v.IsRunning {
		v.closeChan = make(chan struct{})
		v.dialer.PrepareResolveChan()
		go func() {
			select {
			// wait until resolved
			case <-v.dialer.ResolveChan():
				// shutdown VPNService if server name can not reolved
				if !v.dialer.IsVServerReady() {
					log.Println("vServer cannot resolved, shutdown")
					v.StopLoop()
					v.SupportSet.Shutdown()
				}

			// stop waiting if manually closed
			case <-v.closeChan:
			}
		}()

		if v.AsyncResolve {
			go func() {
				v.dialer.PrepareDomain(v.DomainName, v.closeChan, prefIPv6)
				close(v.dialer.ResolveChan())
			}()
		} else {
			v.dialer.PrepareDomain(v.DomainName, v.closeChan, prefIPv6)
			close(v.dialer.ResolveChan())
		}

		err = v.pointloop()
	}
	return
}

/*StopLoop Stop V2Ray main loop
 */
func (v *V2RayPoint) StopLoop() (err error) {
	v.v2rayOP.Lock()
	defer v.v2rayOP.Unlock()
	if v.IsRunning {
		close(v.closeChan)
		v.shutdownInit()
		v.SupportSet.OnEmitStatus(0, "Closed")
	}
	return
}

func (v *V2RayPoint) TerminateByExit() {
	log.Println("OS Exit called")
	os.Exit(0)
}

type WebResult struct {
	RespBody   string
	RespHeader string
	RespError  string
}

//export GetDataFromWeb *WebResult
func GetDataFromWeb(myurl string, mydata string, my_proxy string, mytimeout int, allow_sscrt bool, is_post bool, is_CF_API bool) *WebResult {

	uagent_list := []string{
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/138.0.0.0 Safari/537.36",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:141.0) Gecko/20100101 Firefox/141.0",
		"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.4 Mobile/15E148 Safari/604.1",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/139.0.7258.60 Mobile/15E148 Safari/604.1",
		"Mozilla/5.0 (Android 16; Mobile; rv:141.0) Gecko/141.0 Firefox/141.0",
		"Mozilla/5.0 (Linux; Android 16) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/138.0.7204.180 Mobile Safari/537.36",
		"Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/138.0.0.0 Mobile Safari/537.36",
	}

	uaindex := rand.Intn(len(uagent_list))
	uagent_string := uagent_list[uaindex]

	trp := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: allow_sscrt,
		},
		DialContext: (&net.Dialer{
			Timeout:   5 * time.Second, // dial timeout
			KeepAlive: 15 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 5 * time.Second,
		IdleConnTimeout:       15 * time.Second,
	}

	if my_proxy != "" {
		proxyURL, err := url.Parse(my_proxy)
		if err != nil {
			return &WebResult{"", "", err.Error()}
		}
		trp.Proxy = http.ProxyURL(proxyURL)
	}

	client := &http.Client{
		Transport: trp,
		Timeout:   time.Duration(mytimeout) * time.Millisecond,
	}

	var req *http.Request

	if is_post {
		var err error
		req, err = http.NewRequest("POST", myurl, bytes.NewBuffer([]byte(mydata)))
		if err != nil {
			return &WebResult{"", "", err.Error()}
		}

		if is_CF_API {
			req.Header.Set("Content-Type", "application/json; charset=UTF-8")
			req.Header.Set("Host", "api.cloudflareclient.com")
			req.Header.Set("Connection", "Keep-Alive")
			req.Header.Set("Accept-Encoding", "gzip")
			req.Header.Set("User-Agent", "okhttp/3.12.1")
			req.Header.Set("CF-Client-Version", "a-6.30-3596")
		} else {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json")
			req.Header.Set("User-Agent", uagent_string)
		}

	} else {
		var err error
		req, err = http.NewRequest("GET", myurl, nil)
		if err != nil {
			return &WebResult{"", "", err.Error()}
		}
		req.Header.Set("User-Agent", uagent_string)

	}

	resp, err := client.Do(req)
	if err != nil {
		return &WebResult{"", "", err.Error()}
	}
	defer resp.Body.Close()

	resp_header := resp.Header.Get("X-From-Server")

	var resp_body = ""

	if resp.Header.Get("Content-Encoding") == "gzip" {
		// Create a new GZIP reader
		reader, err := gzip.NewReader(resp.Body)
		if err != nil {
			return &WebResult{"", "", err.Error()}
		}
		defer reader.Close()

		body, err := io.ReadAll(reader)
		if err != nil {
			return &WebResult{"", "", err.Error()}
		}
		resp_body = string(body)

	} else {
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			return &WebResult{"", "", err.Error()}
		}
		resp_body = string(body)
	}

	if resp.StatusCode > 299 {
		return &WebResult{"", resp_header, fmt.Sprintf("%s %d\n%s", "ERR status code:", resp.StatusCode, resp_body)}
	}

	return &WebResult{resp_body, resp_header, ""}
}

// Delegate Funcation
func (v V2RayPoint) QueryStats(tag string, direct string) int64 {
	if v.statsManager == nil {
		return 0
	}
	counter := v.statsManager.GetCounter(fmt.Sprintf("outbound>>>%s>>>traffic>>>%s", tag, direct))
	if counter == nil {
		return 0
	}
	return counter.Set(0)
}

func (v *V2RayPoint) shutdownInit() {
	v.IsRunning = false
	v.Vpoint.Close()
	v.Vpoint = nil
	v.statsManager = nil
}

func (v *V2RayPoint) pointloop() error {
	log.Println("loading core config")
	config, err := v2serial.LoadJSONConfig(strings.NewReader(v.ConfigureFileContent))
	if err != nil {
		log.Println(err)
		return err
	}

	log.Println("new core")
	v.Vpoint, err = v2core.New(config)
	if err != nil {
		v.Vpoint = nil
		log.Println(err)
		return err
	}
	v.statsManager = v.Vpoint.Stats

	log.Println("start core")
	v.IsRunning = true
	if err := v.Vpoint.Start(); err != nil {
		v.IsRunning = false
		log.Println(err)
		return err
	}

	v.SupportSet.Prepare()
	v.SupportSet.Setup("")
	v.SupportSet.OnEmitStatus(0, "Running")
	return nil
}

func (v *V2RayPoint) MeasureDelay(url string) (int64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)

	go func() {
		select {
		case <-v.closeChan:
			// cancel request if close called during meansure
			cancel()
		case <-ctx.Done():
		}
	}()

	return measureInstDelay(ctx, v.Vpoint, url)
}

// InitV2Env set v2 asset path
func InitV2Env(envPath string, key string) {
	//Initialize asset API, Since Raymond Will not let notify the asset location inside Process,
	//We need to set location outside V2Ray
	if len(envPath) > 0 {
		os.Setenv(v2Asset, envPath)
	}
	if len(key) > 0 {
		os.Setenv(xudpBaseKey, key)
	}

	//Now we handle read, fallback to gomobile asset (apk assets)
	v2filesystem.NewFileReader = func(path string) (io.ReadCloser, error) {
		if _, err := os.Stat(path); os.IsNotExist(err) {
			_, file := filepath.Split(path)
			return mobasset.Open(file)
		}
		return os.Open(path)
	}
}

func MeasureOutboundDelay(ConfigureFileContent string, url string) (delay int64, err error) {
	defer recoverToError(&delay, &err)

	config, err := v2serial.LoadJSONConfig(strings.NewReader(ConfigureFileContent))
	if err != nil {
		return -1, err
	}

	// dont listen to anything for test purpose
	config.Inbound = nil
	// keep only basic features
	config.App = measureApps(config.App)

	inst, err := v2core.New(config)
	if err != nil {
		return -1, err
	}
	// deferred, so a panic while measuring still closes it
	defer inst.Close()

	inst.Start()
	return measureInstDelay(context.Background(), inst, url)
}

// recoverToError, deferred first thing in an exported call, turns a panic on
// the calling goroutine into a failed result (-1 and an error). Under gomobile
// a panic nobody recovers kills the whole process, and the app's test service
// shares its process with the VPN. A panic in a goroutine the core started on
// its own can't be caught from here.
func recoverToError(ms *int64, err *error) {
	if r := recover(); r != nil {
		*ms = -1
		*err = fmt.Errorf("panic: %v", r)
	}
}

// measureApps picks the apps MeasureOutboundDelay keeps: the first five, in the
// order cores before v1.26.11 built them:
//
//	(fakedns), log, dispatcher, InboundConfig, OutboundConfig, (api), (metrics),
//	(stats), router, dns, (policy), ...
//
// Since v1.26.11 the core appends InboundConfig last instead, so a plain
// App[:5] would drop it and shift the next app into the five -- the DNS app,
// in a typical config -- changing what the delay test measures. Moving it back
// in front of OutboundConfig keeps the old selection exactly, and is a no-op on
// an older core. Unlike App[:5], this never slices past len on a config with
// fewer than five apps.
func measureApps(apps []*serial.TypedMessage) []*serial.TypedMessage {
	inboundType := serial.GetMessageType(&proxyman.InboundConfig{})
	outboundType := serial.GetMessageType(&proxyman.OutboundConfig{})

	ordered := make([]*serial.TypedMessage, 0, len(apps))
	var inbound *serial.TypedMessage
	for _, app := range apps {
		if app == nil {
			continue
		}
		if inbound == nil && app.Type == inboundType {
			inbound = app
			continue
		}
		ordered = append(ordered, app)
	}
	if inbound != nil {
		at := len(ordered)
		for i, app := range ordered {
			if app.Type == outboundType {
				at = i
				break
			}
		}
		ordered = slices.Insert(ordered, at, inbound)
	}

	if len(ordered) > 5 {
		ordered = ordered[:5]
	}
	return ordered
}

// inject our own log writer
//
// Done once at load, not in NewV2RayPoint: the core keeps these in a plain map
// since v1.26.12, and writing to it while another instance is being created (a
// delay test, say) would kill the process.
func init() {
	v2applog.HandlerCreators[v2applog.LogType_Console] =
		func(lt v2applog.LogType,
			options v2applog.HandlerCreatorOptions) (v2commlog.Handler, error) {
			return v2commlog.NewLogger(createStdoutLogWriter()), nil
		}
}

/*NewV2RayPoint new V2RayPoint*/
func NewV2RayPoint(s V2RayVPNServiceSupportsSet, adns bool) *V2RayPoint {
	dialer := NewPreotectedDialer(s)
	v2internet.UseAlternativeSystemDialer(dialer)
	return &V2RayPoint{
		SupportSet:   s,
		dialer:       dialer,
		AsyncResolve: adns,
	}
}

/*
CheckVersionX string
This func will return libv2ray binding version and V2Ray version used.
*/
func CheckVersionX() string {
	return fmt.Sprintf("Mahsa-XrayCore v%s", v2core.Version())
}

func measureInstDelay(ctx context.Context, inst *v2core.Instance, url string) (int64, error) {
	if inst == nil {
		return -1, errors.New("core instance nil")
	}

	tr := &http.Transport{
		TLSHandshakeTimeout: 6 * time.Second,
		DisableKeepAlives:   true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			dest, err := v2net.ParseDestination(fmt.Sprintf("%s:%s", network, addr))
			if err != nil {
				return nil, err
			}
			return v2core.Dial(ctx, inst, dest)
		},
	}

	c := &http.Client{
		Transport: tr,
		Timeout:   12 * time.Second,
	}

	if len(url) <= 0 {
		url = "https://www.google.com/generate_204"
	}
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return -1, err
	}
	start := time.Now()
	resp, err := c.Do(req)
	if err != nil {
		return -1, err
	}
	resp.Body.Close()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		return -1, fmt.Errorf("status != 20x: %s", resp.Status)
	}
	return time.Since(start).Milliseconds(), nil
}

// This struct creates our own log writer without datatime stamp
// As Android adds time stamps on each line
type consoleLogWriter struct {
	logger *log.Logger
}

func (w *consoleLogWriter) Write(s string) error {
	w.logger.Print(s)
	return nil
}

func (w *consoleLogWriter) Close() error {
	return nil
}

// This logger won't print data/time stamps
func createStdoutLogWriter() v2commlog.WriterCreator {
	return func() v2commlog.Writer {
		return &consoleLogWriter{
			logger: log.New(os.Stdout, "", 0)}
	}
}
