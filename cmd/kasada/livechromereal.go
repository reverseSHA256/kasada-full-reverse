package main

// Measurement against REAL headed Chrome, in pure Go.
//
// Why this exists. Every "measured in Chrome" value taken earlier in this
// session came from the chrome-devtools MCP, and the MCP turned out to be
// running **Google Chrome for Testing 152.0.7977.82** with
// `--enable-automation --headless=new --disable-extensions --mute-audio`. The
// page reported `navigator.webdriver: true` and a `HeadlessChrome/152.0.0.0`
// user agent. The real browser on this machine is **Google Chrome
// 155.0.8059.85**, which is also the build our fixture's user agent claims. So
// those readings were taken from a different, automation-flagged browser three
// versions older than the target, and anything version-sensitive — the global
// name lists above all — has to be retaken here.
//
// This speaks CDP directly over a websocket with no third-party dependency, so
// it is a Go research tool like the rest of the toolchain. It is a RESEARCH
// path only: CLAUDE.md forbids CDP, a browser or a JS engine anywhere on the
// header-emission path, and nothing here is reachable from it.
//
// Start the browser first (headed, no automation flags, its own profile):
//
//	"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
//	  --remote-debugging-port=9333 --user-data-dir=<dir> \
//	  --no-first-run --no-default-browser-check about:blank
//
// then: -mode live-chrome-measure -input http://127.0.0.1:9333
//
//	-scenario <file.js> -reference <page url> -out <dir>
//
// `--remote-debugging-port` alone does NOT set navigator.webdriver; only
// `--enable-automation` does. The mode reports webdriver and the user agent
// with every result so a contaminated browser can never be mistaken for a
// clean one again.
import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// liveWSConn is a minimal RFC 6455 client: enough for CDP, which uses text
// frames and no extensions. Client frames must be masked; server frames are
// not. Continuation and control frames are handled because Chrome does split
// large evaluation results.
type liveWSConn struct {
	conn net.Conn
	read *bufio.Reader
}

func liveWSDial(wsURL string) (*liveWSConn, error) {
	parsed, err := url.Parse(wsURL)
	if err != nil {
		return nil, err
	}
	host := parsed.Host
	if !strings.Contains(host, ":") {
		host += ":80"
	}
	conn, err := net.DialTimeout("tcp", host, 10*time.Second)
	if err != nil {
		return nil, err
	}
	key := make([]byte, 16)
	if _, err = rand.Read(key); err != nil {
		conn.Close()
		return nil, err
	}
	encoded := base64.StdEncoding.EncodeToString(key)
	path := parsed.Path
	if parsed.RawQuery != "" {
		path += "?" + parsed.RawQuery
	}
	request := "GET " + path + " HTTP/1.1\r\nHost: " + parsed.Host +
		"\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: " + encoded +
		"\r\nSec-WebSocket-Version: 13\r\n\r\n"
	if _, err = conn.Write([]byte(request)); err != nil {
		conn.Close()
		return nil, err
	}
	reader := bufio.NewReaderSize(conn, 1<<20)
	response, err := http.ReadResponse(reader, nil)
	if err != nil {
		conn.Close()
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusSwitchingProtocols {
		conn.Close()
		return nil, fmt.Errorf("websocket upgrade refused: %s", response.Status)
	}
	sum := sha1.Sum([]byte(encoded + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	if got := response.Header.Get("Sec-WebSocket-Accept"); got != base64.StdEncoding.EncodeToString(sum[:]) {
		conn.Close()
		return nil, fmt.Errorf("websocket accept mismatch")
	}
	return &liveWSConn{conn: conn, read: reader}, nil
}

func (c *liveWSConn) Close() error { return c.conn.Close() }

// WriteText sends one masked text frame.
func (c *liveWSConn) WriteText(payload []byte) error {
	header := []byte{0x81}
	n := len(payload)
	switch {
	case n < 126:
		header = append(header, byte(n)|0x80)
	case n < 1<<16:
		header = append(header, 126|0x80, 0, 0)
		binary.BigEndian.PutUint16(header[2:], uint16(n))
	default:
		header = append(header, 127|0x80, 0, 0, 0, 0, 0, 0, 0, 0)
		binary.BigEndian.PutUint64(header[2:], uint64(n))
	}
	mask := make([]byte, 4)
	if _, err := rand.Read(mask); err != nil {
		return err
	}
	header = append(header, mask...)
	masked := make([]byte, n)
	for i := 0; i < n; i++ {
		masked[i] = payload[i] ^ mask[i%4]
	}
	if _, err := c.conn.Write(header); err != nil {
		return err
	}
	_, err := c.conn.Write(masked)
	return err
}

// ReadMessage returns the next complete text message, answering pings and
// skipping other control frames.
func (c *liveWSConn) ReadMessage() ([]byte, error) {
	var message []byte
	for {
		first, err := c.read.ReadByte()
		if err != nil {
			return nil, err
		}
		opcode := first & 0x0f
		final := first&0x80 != 0
		second, err := c.read.ReadByte()
		if err != nil {
			return nil, err
		}
		length := uint64(second & 0x7f)
		switch length {
		case 126:
			var size uint16
			if err = binary.Read(c.read, binary.BigEndian, &size); err != nil {
				return nil, err
			}
			length = uint64(size)
		case 127:
			if err = binary.Read(c.read, binary.BigEndian, &length); err != nil {
				return nil, err
			}
		}
		// A server frame is never masked, so there is no masking key to read.
		payload := make([]byte, length)
		if _, err = io.ReadFull(c.read, payload); err != nil {
			return nil, err
		}
		switch opcode {
		case 0x8:
			return nil, fmt.Errorf("websocket closed by peer")
		case 0x9:
			// Ping: reply with a masked pong so the browser keeps the socket.
			pong := append([]byte{0x8a}, byte(len(payload))|0x80)
			mask := make([]byte, 4)
			if _, err = rand.Read(mask); err != nil {
				return nil, err
			}
			pong = append(pong, mask...)
			for i := range payload {
				pong = append(pong, payload[i]^mask[i%4])
			}
			if _, err = c.conn.Write(pong); err != nil {
				return nil, err
			}
			continue
		case 0xa:
			continue
		}
		message = append(message, payload...)
		if final {
			return message, nil
		}
	}
}

// liveCDPSession is one page's CDP channel with monotonic ids.
type liveCDPSession struct {
	ws    *liveWSConn
	next  int
	Event func(string, map[string]any)
	// RawEvent receives the event's untouched JSON. Decoding into a Go map
	// loses object key ORDER, and for Network.requestWillBeSentExtraInfo that
	// order IS the measurement: it is the order Chrome put the request headers
	// on the wire, which no Go client can be made to match without knowing it.
	RawEvent func(string, []byte)
}

func (s *liveCDPSession) Call(method string, params map[string]any) (map[string]any, error) {
	s.next++
	id := s.next
	request := map[string]any{"id": id, "method": method}
	if params != nil {
		request["params"] = params
	}
	encoded, err := json.Marshal(request)
	if err != nil {
		return nil, err
	}
	if err = s.ws.WriteText(encoded); err != nil {
		return nil, err
	}
	// CDP interleaves events with replies; keep reading until our id comes back.
	for {
		raw, err := s.ws.ReadMessage()
		if err != nil {
			return nil, err
		}
		var reply struct {
			ID     int            `json:"id"`
			Result map[string]any `json:"result"`
			Error  map[string]any `json:"error"`
			Method string         `json:"method"`
			Params map[string]any `json:"params"`
		}
		if err = json.Unmarshal(raw, &reply); err != nil {
			continue
		}
		if reply.ID != id {
			if reply.Method != "" && s.Event != nil {
				s.Event(reply.Method, reply.Params)
			}
			if reply.Method != "" && s.RawEvent != nil {
				s.RawEvent(reply.Method, raw)
			}
			continue
		}
		if reply.Error != nil {
			return nil, fmt.Errorf("%s: %v", method, reply.Error)
		}
		return reply.Result, nil
	}
}

// liveChromeMeasure navigates real Chrome to pageURL and evaluates the
// JavaScript in scenarioFile there, writing the result as evidence.
func liveChromeMeasure(base, scenarioFile, pageURL, out string) error {
	if base == "" || scenarioFile == "" || out == "" {
		return fmt.Errorf("-input must be the DevTools base (e.g. http://127.0.0.1:9333), " +
			"-scenario a .js file whose body is evaluated, -out a directory")
	}
	expression, err := os.ReadFile(scenarioFile)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 20 * time.Second}
	version := map[string]any{}
	if response, err := client.Get(base + "/json/version"); err == nil {
		defer response.Body.Close()
		_ = json.NewDecoder(response.Body).Decode(&version)
	} else {
		return fmt.Errorf("no DevTools endpoint at %s (is real Chrome running with "+
			"--remote-debugging-port?): %w", base, err)
	}
	// A fresh tab per measurement, so one scenario cannot inherit another's page.
	target := base + "/json/new?" + url.QueryEscape(pageURL)
	request, err := http.NewRequest(http.MethodPut, target, nil)
	if err != nil {
		return err
	}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	var tab struct {
		ID                   string `json:"id"`
		WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
	}
	if err = json.NewDecoder(response.Body).Decode(&tab); err != nil {
		return err
	}
	if tab.WebSocketDebuggerURL == "" {
		return fmt.Errorf("Chrome did not return a debugger websocket for %q", pageURL)
	}
	defer func() {
		if tab.ID != "" {
			if closing, err := client.Get(base + "/json/close/" + tab.ID); err == nil {
				closing.Body.Close()
			}
		}
	}()
	ws, err := liveWSDial(tab.WebSocketDebuggerURL)
	if err != nil {
		return err
	}
	defer ws.Close()
	session := &liveCDPSession{ws: ws}
	networkEvents := []map[string]any{}
	jsonEvents := []map[string]any{}
	rawHeaderEvents := [][]byte{}
	if os.Getenv("LIVE_CHROME_NETWORK") == "1" {
		session.RawEvent = func(method string, raw []byte) {
			// Only the two events whose payload carries request headers, so the
			// raw log stays small enough to read.
			if method == "Network.requestWillBeSentExtraInfo" || method == "Network.requestWillBeSent" {
				rawHeaderEvents = append(rawHeaderEvents, append([]byte(nil), raw...))
			}
		}
	}
	if os.Getenv("LIVE_CHROME_NETWORK") == "1" || os.Getenv("LIVE_CHROME_JSON_WITNESS") == "1" ||
		os.Getenv("LIVE_CHROME_INIT_SCRIPT") != "" {
		session.Event = func(method string, params map[string]any) {
			if strings.HasPrefix(method, "Network.") {
				networkEvents = append(networkEvents, map[string]any{"method": method, "params": params})
			}
			if method == "Runtime.consoleAPICalled" && (os.Getenv("LIVE_CHROME_JSON_WITNESS") == "1" ||
				os.Getenv("LIVE_CHROME_INIT_SCRIPT") != "") {
				jsonEvents = append(jsonEvents, params)
			}
		}
		if _, err = session.Call("Network.enable", map[string]any{"maxPostDataSize": 4 << 20}); err != nil {
			return err
		}
	}
	if _, err = session.Call("Runtime.enable", nil); err != nil {
		return err
	}
	if _, err = session.Call("Page.enable", nil); err != nil {
		return err
	}
	if os.Getenv("LIVE_CHROME_JSON_WITNESS") == "1" {
		if _, err = session.Call("Page.addScriptToEvaluateOnNewDocument", map[string]any{"source": liveChromeJSONWitness}); err != nil {
			return err
		}
	}
	// LIVE_CHROME_INIT_SCRIPT injects an arbitrary file BEFORE the document's
	// own scripts. The /tl body's key material never leaves the page — the key
	// is material[:16] and only the 8-byte identifier is in the body — so a
	// real browser body can be read only by instrumenting the page that built
	// it, and that instrumentation has to be in place before the SDK runs.
	// Evaluating it as a scenario is too late.
	if path := os.Getenv("LIVE_CHROME_INIT_SCRIPT"); path != "" {
		source, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if _, err = session.Call("Page.addScriptToEvaluateOnNewDocument",
			map[string]any{"source": string(source)}); err != nil {
			return err
		}
	}
	// Chrome 155 opens the tab at about:blank and ignores the url parameter of
	// /json/new, so navigate explicitly. MEASURED: without this the page
	// identity came back as about:blank.
	if pageURL != "" && pageURL != "about:blank" {
		if _, err = session.Call("Page.navigate", map[string]any{"url": pageURL}); err != nil {
			return err
		}
	}
	// Give the document time to run its own scripts before measuring; the /fp
	// page boots the SDK on load.
	deadline := time.Now().Add(12 * time.Second)
	for time.Now().Before(deadline) {
		state, err := session.Call("Runtime.evaluate", map[string]any{
			"expression":    `document.readyState + "|" + location.href`,
			"returnByValue": true})
		if err == nil {
			if result, ok := state["result"].(map[string]any); ok {
				value, _ := result["value"].(string)
				// Both conditions: loaded AND actually at the requested page, so
				// a still-blank tab is never measured as if it were the target.
				if strings.HasPrefix(value, "complete|") &&
					(pageURL == "" || !strings.HasSuffix(value, "|about:blank")) {
					break
				}
			}
		}
		time.Sleep(400 * time.Millisecond)
	}
	// Always report what browser answered, so a contaminated one is visible.
	identity, err := session.Call("Runtime.evaluate", map[string]any{
		"expression": `JSON.stringify({ua:navigator.userAgent,webdriver:navigator.webdriver,` +
			`brands:(navigator.userAgentData?navigator.userAgentData.brands.map(b=>b.brand+" "+b.version).join(", "):"none"),` +
			`href:location.href})`,
		"returnByValue": true})
	if err != nil {
		return err
	}
	evaluated, err := session.Call("Runtime.evaluate", map[string]any{
		"expression": string(expression), "returnByValue": true, "awaitPromise": true,
		"timeout": 30000})
	if err != nil {
		return err
	}
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	if os.Getenv("LIVE_CHROME_JSON_WITNESS") == "1" || os.Getenv("LIVE_CHROME_INIT_SCRIPT") != "" {
		if err = writeJSON(filepath.Join(out, "json-witness-events.json"), jsonEvents); err != nil {
			return err
		}
	}
	if os.Getenv("LIVE_CHROME_NETWORK") == "1" {
		responses := []map[string]any{}
		ids := []string{}
		for _, event := range networkEvents {
			params, _ := event["params"].(map[string]any)
			response, _ := params["response"].(map[string]any)
			responseURL, _ := response["url"].(string)
			if event["method"] == "Network.responseReceived" && strings.HasSuffix(responseURL, "/tl") {
				id, _ := params["requestId"].(string)
				ids = append(ids, id)
				responses = append(responses, map[string]any{"request_id": id, "response": response})
			}
		}
		for index, id := range ids {
			body, bodyErr := session.Call("Network.getResponseBody", map[string]any{"requestId": id})
			if bodyErr != nil {
				responses[index]["body_error"] = bodyErr.Error()
			} else {
				responses[index]["body"] = body
			}
		}
		if err = writeJSON(filepath.Join(out, "network-events.json"), networkEvents); err != nil {
			return err
		}
		if len(rawHeaderEvents) > 0 {
			var lines bytes.Buffer
			for _, raw := range rawHeaderEvents {
				lines.Write(raw)
				lines.WriteByte('\n')
			}
			if err = os.WriteFile(filepath.Join(out, "network-raw.jsonl"), lines.Bytes(), 0600); err != nil {
				return err
			}
		}
		if err = writeJSON(filepath.Join(out, "tl-responses.json"), responses); err != nil {
			return err
		}
	}
	unwrap := func(m map[string]any) any {
		if result, ok := m["result"].(map[string]any); ok {
			if value, present := result["value"]; present {
				return value
			}
			return result
		}
		return m
	}
	name := strings.TrimSuffix(filepath.Base(scenarioFile), ".js")
	// A scenario that returns a JSON STRING also gets written unwrapped, so an
	// existing generator can consume it directly instead of reaching through
	// this mode's envelope. Capture and generation stay separate steps.
	if text, ok := unwrap(evaluated).(string); ok {
		var probe any
		if json.Unmarshal([]byte(text), &probe) == nil {
			if err = os.WriteFile(filepath.Join(out, name+".raw.json"), []byte(text), 0600); err != nil {
				return err
			}
			fmt.Printf("  unwrapped capture: %s\n", filepath.Join(out, name+".raw.json"))
		}
	}
	report := map[string]any{
		"browser": version, "page": pageURL, "scenario": scenarioFile,
		"page_identity": unwrap(identity), "result": unwrap(evaluated),
		"exception": evaluated["exceptionDetails"],
		"limitation": "Real headed Chrome over CDP. CDP is a research tool only and is " +
			"never on the header-emission path. page_identity records the user agent and " +
			"navigator.webdriver of the browser that answered.",
	}
	fmt.Printf("real Chrome %v\n  identity: %v\n", version["Browser"], unwrap(identity))
	return writeJSON(filepath.Join(out, name+".json"), report)
}

// Research-only observation of JSON in the page and its same-origin iframes.
// It wraps intrinsics, so this capture must never be labelled an untouched
// browser baseline or be used as the Go solver's live header emission path.
const liveChromeJSONWitness = `(function(){
const seen=new WeakSet(),emit=console.debug.bind(console),encode=JSON.stringify;
function witness(w){try{
 const j=w.JSON;if(seen.has(j))return;seen.add(j);
 for(const name of ["parse","stringify"]){const original=j[name],d=Object.getOwnPropertyDescriptor(j,name);
  d.value=new Proxy(original,{apply(target,receiver,args){const value=Reflect.apply(target,receiver,args);
   if(name==="parse"&&Array.isArray(value)&&value.length===24&&value.every(x=>Number.isInteger(x)&&x>=0&&x<=255))
    emit("SSO_JSON_WITNESS",Reflect.apply(encode,JSON,[{kind:"material",value:Array.from(value)}]));
   if(name==="stringify"&&Array.isArray(args[0])&&args[0].length>=450&&args[0].length<=460&&typeof value==="string")
    emit("SSO_JSON_WITNESS",Reflect.apply(encode,JSON,[{kind:"plaintext",value}]));
   return value}});Object.defineProperty(j,name,d)}
 const p=w.HTMLIFrameElement&&w.HTMLIFrameElement.prototype,d=p&&Object.getOwnPropertyDescriptor(p,"contentWindow");
 if(d&&d.get){const get=d.get;d.get=new Proxy(get,{apply(target,receiver,args){const child=Reflect.apply(target,receiver,args);if(child)witness(child);return child}});Object.defineProperty(p,"contentWindow",d)}
}catch(e){emit("SSO_JSON_WITNESS_ERROR",String(e))}}
witness(window)})();`
