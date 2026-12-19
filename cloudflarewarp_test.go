package cloudflarewarp_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	plugin "github.com/freedomsarge/cloudflarewarp"
)

// Cloudflare API mock response.
const cfAPIMockResponse = `{` +
	`"result":{` +
	`"ipv4_cidrs":["173.245.48.0/20","103.21.244.0/22","203.0.113.0/24"],` +
	`"ipv6_cidrs":["2400:cb00::/32","2606:4700::/32"],` +
	`"etag":"38f79d050aa027e3be3865e495dcc9bc"` +
	`},` +
	`"success":true,` +
	`"errors":[],` +
	`"messages":[]` +
	`}`

func newTestServer(status int, body string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodGet {
			rw.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		rw.Header().Set("Content-Type", "application/json")
		rw.WriteHeader(status)
		fmt.Fprint(rw, body)
	}))
}

// recordingHandler records whether it was called and the request it got.
type recordingHandler struct {
	called bool
	req    *http.Request
}

func (h *recordingHandler) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	h.called = true
	h.req = req
	rw.WriteHeader(http.StatusOK)
}

func newHandler(t *testing.T, status int, body string, cfg *plugin.Config) (http.Handler, *recordingHandler) {
	t.Helper()

	server := newTestServer(status, body)
	t.Cleanup(server.Close)
	t.Cleanup(plugin.SetCFAPI(server.URL))

	next := &recordingHandler{}
	handler, err := plugin.New(context.Background(), next, cfg, "cloudflarewarp")
	if err != nil {
		t.Fatal(err)
	}
	return handler, next
}

type testCase struct {
	desc    string
	remote  string
	headers map[string]string

	expectStatus int
	expect       map[string]string
}

func runCases(t *testing.T, handler http.Handler, next *recordingHandler, cases []testCase) {
	t.Helper()

	for _, test := range cases {
		t.Run(test.desc, func(t *testing.T) {
			*next = recordingHandler{}
			recorder := httptest.NewRecorder()

			req := httptest.NewRequest(http.MethodGet, "http://localhost", nil)
			req.RemoteAddr = test.remote
			for k, v := range test.headers {
				req.Header.Set(k, v)
			}

			handler.ServeHTTP(recorder, req)

			if recorder.Code != test.expectStatus {
				t.Fatalf("status = %d, expected %d", recorder.Code, test.expectStatus)
			}
			if test.expectStatus != http.StatusOK {
				if next.called {
					t.Fatal("next handler was called for a rejected request")
				}
				return
			}
			if !next.called {
				t.Fatal("next handler was not called")
			}
			for k, v := range test.expect {
				if got := next.req.Header.Get(k); got != v {
					t.Errorf("header %s = %q, expected %q", k, got, v)
				}
			}
		})
	}
}

func TestServeHTTP(t *testing.T) {
	cfg := plugin.CreateConfig()
	cfg.TrustIP = []string{"172.18.0.1/32", "192.168.1.10"}
	cfg.AllowIP = []string{"10.10.0.0/16"}

	handler, next := newHandler(t, http.StatusOK, cfAPIMockResponse, cfg)

	runCases(t, handler, next, []testCase{
		{
			desc:         "blank scheme",
			remote:       "103.21.244.23:36001",
			headers:      map[string]string{"Cf-Connecting-Ip": "10.0.0.1"},
			expectStatus: http.StatusOK,
			expect: map[string]string{
				"X-Is-Trusted": "yes", "X-Real-Ip": "10.0.0.1", "X-Forwarded-For": "10.0.0.1", "X-Forwarded-Proto": "",
			},
		},
		{
			desc:         "https scheme",
			remote:       "103.21.244.23:36001",
			headers:      map[string]string{"Cf-Connecting-Ip": "10.0.0.1", "Cf-Visitor": `{"scheme":"https"}`},
			expectStatus: http.StatusOK,
			expect: map[string]string{
				"X-Is-Trusted": "yes", "X-Real-Ip": "10.0.0.1", "X-Forwarded-For": "10.0.0.1", "X-Forwarded-Proto": "https",
			},
		},
		{
			desc:         "range only in fetched list",
			remote:       "203.0.113.5:36001",
			headers:      map[string]string{"Cf-Connecting-Ip": "10.0.0.1"},
			expectStatus: http.StatusOK,
			expect:       map[string]string{"X-Real-Ip": "10.0.0.1"},
		},
		{
			desc:         "not trusted",
			remote:       "10.0.1.20:36001",
			headers:      map[string]string{"Cf-Connecting-Ip": "127.0.0.2"},
			expectStatus: http.StatusForbidden,
		},
		{
			desc:         "trusted ipv6",
			remote:       "[2400:cb00::1]:36001",
			headers:      map[string]string{"Cf-Connecting-Ip": "1001:3984:3989::1"},
			expectStatus: http.StatusOK,
			expect: map[string]string{
				"X-Is-Trusted": "yes", "X-Real-Ip": "1001:3984:3989::1", "X-Forwarded-For": "1001:3984:3989::1",
			},
		},
		{
			desc:         "custom trusted CIDR",
			remote:       "172.18.0.1:36001",
			headers:      map[string]string{"Cf-Connecting-Ip": "10.0.0.1"},
			expectStatus: http.StatusOK,
			expect:       map[string]string{"X-Is-Trusted": "yes", "X-Real-Ip": "10.0.0.1"},
		},
		{
			desc:         "custom trusted bare IP",
			remote:       "192.168.1.10:36001",
			headers:      map[string]string{"Cf-Connecting-Ip": "10.0.0.1"},
			expectStatus: http.StatusOK,
			expect:       map[string]string{"X-Is-Trusted": "yes", "X-Real-Ip": "10.0.0.1"},
		},
		{
			desc:         "trusted without Cf-Connecting-Ip",
			remote:       "103.21.244.23:36001",
			headers:      map[string]string{"X-Real-Ip": "1.2.3.4"},
			expectStatus: http.StatusOK,
			expect:       map[string]string{"X-Is-Trusted": "yes", "X-Real-Ip": "1.2.3.4"},
		},
		{
			desc:   "invalid Cf-Visitor JSON",
			remote: "103.21.244.23:36001",
			headers: map[string]string{
				"Cf-Connecting-Ip": "10.0.0.1", "Cf-Visitor": "not json", "X-Forwarded-For": "6.6.6.6",
			},
			expectStatus: http.StatusOK,
			expect: map[string]string{
				"X-Is-Trusted": "danger", "Cf-Connecting-Ip": "", "Cf-Visitor": "",
				"X-Forwarded-For": "", "X-Real-Ip": "103.21.244.23",
			},
		},
		{
			desc:         "unknown Cf-Visitor scheme",
			remote:       "103.21.244.23:36001",
			headers:      map[string]string{"Cf-Connecting-Ip": "10.0.0.1", "Cf-Visitor": `{"scheme":"javascript"}`},
			expectStatus: http.StatusOK,
			expect:       map[string]string{"X-Is-Trusted": "danger", "X-Forwarded-Proto": ""},
		},
		{
			desc:         "invalid Cf-Connecting-Ip",
			remote:       "103.21.244.23:36001",
			headers:      map[string]string{"Cf-Connecting-Ip": "1.2.3.4, 5.6.7.8"},
			expectStatus: http.StatusOK,
			expect:       map[string]string{"X-Is-Trusted": "danger", "X-Real-Ip": "103.21.244.23"},
		},
		{
			desc:         "spoofed X-Is-Trusted is replaced",
			remote:       "103.21.244.23:36001",
			headers:      map[string]string{"X-Is-Trusted": "forged"},
			expectStatus: http.StatusOK,
			expect:       map[string]string{"X-Is-Trusted": "yes"},
		},
		{
			desc:   "allowed IP cannot spoof client IP",
			remote: "10.10.3.4:36001",
			headers: map[string]string{
				"Cf-Connecting-Ip": "8.8.8.8", "Cf-Visitor": `{"scheme":"https"}`, "X-Real-Ip": "10.10.3.4",
			},
			expectStatus: http.StatusOK,
			expect: map[string]string{
				"X-Is-Trusted": "yes", "Cf-Connecting-Ip": "", "Cf-Visitor": "", "X-Real-Ip": "10.10.3.4",
			},
		},
		{
			desc:         "unparseable remote address",
			remote:       "garbage",
			expectStatus: http.StatusBadRequest,
		},
	})
}

func TestFallbackWhenAPIFails(t *testing.T) {
	tests := []struct {
		desc   string
		status int
		body   string
	}{
		{desc: "server error", status: http.StatusInternalServerError, body: "oops"},
		{desc: "success false", status: http.StatusOK, body: `{"result":{},"success":false,"errors":[{"code":1,"message":"nope"}]}`},
		{desc: "empty lists", status: http.StatusOK, body: `{"result":{"ipv4_cidrs":[],"ipv6_cidrs":[]},"success":true}`},
	}

	for _, test := range tests {
		t.Run(test.desc, func(t *testing.T) {
			handler, next := newHandler(t, test.status, test.body, plugin.CreateConfig())

			runCases(t, handler, next, []testCase{
				{
					desc:         "built-in Cloudflare range is trusted",
					remote:       "104.16.0.1:443",
					headers:      map[string]string{"Cf-Connecting-Ip": "10.0.0.1"},
					expectStatus: http.StatusOK,
					expect:       map[string]string{"X-Real-Ip": "10.0.0.1"},
				},
				{
					desc:         "other source is rejected",
					remote:       "203.0.113.5:443",
					expectStatus: http.StatusForbidden,
				},
			})
		})
	}
}

func TestConfigErrors(t *testing.T) {
	tests := []struct {
		desc   string
		modify func(*plugin.Config)
	}{
		{desc: "invalid duration", modify: func(c *plugin.Config) { c.RefreshInterval = "invalid-duration" }},
		{desc: "zero interval", modify: func(c *plugin.Config) { c.RefreshInterval = "0s" }},
		{desc: "negative interval", modify: func(c *plugin.Config) { c.RefreshInterval = "-1h" }},
		{desc: "interval below minimum", modify: func(c *plugin.Config) { c.RefreshInterval = "10s" }},
		{desc: "invalid trusted IP", modify: func(c *plugin.Config) { c.TrustIP = []string{"not-an-ip"} }},
		{desc: "invalid trusted CIDR", modify: func(c *plugin.Config) { c.TrustIP = []string{"10.0.0.0/99"} }},
		{desc: "invalid allowed IP", modify: func(c *plugin.Config) { c.AllowIP = []string{"nope"} }},
	}

	for _, test := range tests {
		t.Run(test.desc, func(t *testing.T) {
			cfg := plugin.CreateConfig()
			test.modify(cfg)

			next := http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {})
			if _, err := plugin.New(context.Background(), next, cfg, "cloudflarewarp"); err == nil {
				t.Fatal("expected error, got none")
			}
		})
	}
}
