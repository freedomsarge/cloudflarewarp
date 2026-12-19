// Package cloudflarewarp Traefik Plugin.
package cloudflarewarp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultCFAPI       = "https://api.cloudflare.com/client/v4/ips"
	httpTimeout        = 5 * time.Second
	maxResponseBytes   = 1 << 20
	minRefreshInterval = time.Minute
	retryMin           = 30 * time.Second

	xRealIP        = "X-Real-Ip"
	xCfTrusted     = "X-Is-Trusted"
	xForwardFor    = "X-Forwarded-For"
	xForwardProto  = "X-Forwarded-Proto"
	cfConnectingIP = "Cf-Connecting-Ip"
	cfVisitor      = "Cf-Visitor"
)

// cfAPI is the Cloudflare API URL. Tests override it.
var cfAPI = defaultCFAPI

// fallbackCIDRs are Cloudflare's published ranges, used until the first
// successful fetch so that an unreachable API does not block traffic.
var fallbackCIDRs = []string{
	"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
	"141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
	"197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
	"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
	"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
	"2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/31",
}

var httpClient = &http.Client{Timeout: httpTimeout}

// Config the plugin configuration.
type Config struct {
	// RefreshInterval is the interval between IP range updates.
	RefreshInterval string `json:"refreshInterval,omitempty"`
	// TrustIP lists IPs or CIDR ranges treated like Cloudflare: their
	// Cf-Connecting-Ip and Cf-Visitor headers are honored.
	TrustIP []string `json:"trustip,omitempty"`
	// AllowIP lists IPs or CIDR ranges that may reach the service directly.
	// Their Cloudflare headers are removed, so they cannot spoof a client IP.
	AllowIP []string `json:"allowip,omitempty"`
}

// CreateConfig creates the default plugin configuration.
func CreateConfig() *Config {
	return &Config{
		RefreshInterval: "24h",
	}
}

// RealIPOverWriter is a plugin that overwrite true IP.
type RealIPOverWriter struct {
	next http.Handler
	name string

	ips        *ipstore
	trustedIPs []*net.IPNet
	allowedIPs []*net.IPNet
}

// CFVisitorHeader definition for the header value.
type CFVisitorHeader struct {
	Scheme string `json:"scheme"`
}

// New created a new plugin.
func New(_ context.Context, next http.Handler, config *Config, name string) (http.Handler, error) {
	refreshInterval, err := time.ParseDuration(config.RefreshInterval)
	if err != nil {
		return nil, fmt.Errorf("failed to parse refresh interval: %w", err)
	}
	if refreshInterval < minRefreshInterval {
		return nil, fmt.Errorf("refresh interval must be at least %s, got %s", minRefreshInterval, refreshInterval)
	}

	trustedIPs, err := parseCIDRs(config.TrustIP)
	if err != nil {
		return nil, fmt.Errorf("failed to parse trusted IPs: %w", err)
	}

	allowedIPs, err := parseCIDRs(config.AllowIP)
	if err != nil {
		return nil, fmt.Errorf("failed to parse allowed IPs: %w", err)
	}

	ips, err := getStore(cfAPI, refreshInterval)
	if err != nil {
		return nil, err
	}

	return &RealIPOverWriter{
		next:       next,
		name:       name,
		ips:        ips,
		trustedIPs: trustedIPs,
		allowedIPs: allowedIPs,
	}, nil
}

func (r *RealIPOverWriter) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	host, _, err := net.SplitHostPort(req.RemoteAddr)
	if err != nil {
		host = req.RemoteAddr
	}
	remoteIP := net.ParseIP(host)
	if remoteIP == nil {
		http.Error(rw, "Unknown source", http.StatusBadRequest)
		return
	}

	// Never let the client choose this header.
	req.Header.Del(xCfTrusted)

	trusted := r.ips.Contains(remoteIP) || containsIP(r.trustedIPs, remoteIP)
	if !trusted {
		if !containsIP(r.allowedIPs, remoteIP) {
			http.Error(rw, "Not Cloudflare or TrustedIP", http.StatusForbidden)
			return
		}
		// Allowed but not trusted: drop headers it could use to spoof.
		req.Header.Del(cfConnectingIP)
		req.Header.Del(cfVisitor)
		req.Header.Set(xCfTrusted, "yes")
		r.next.ServeHTTP(rw, req)
		return
	}

	connectingIP := strings.TrimSpace(req.Header.Get(cfConnectingIP))
	if connectingIP == "" {
		req.Header.Set(xCfTrusted, "yes")
		r.next.ServeHTTP(rw, req)
		return
	}

	clientIP := net.ParseIP(connectingIP)
	if clientIP == nil {
		r.serveDanger(rw, req, remoteIP)
		return
	}

	if visitor := req.Header.Get(cfVisitor); visitor != "" {
		scheme, ok := parseVisitor(visitor)
		if !ok {
			r.serveDanger(rw, req, remoteIP)
			return
		}
		req.Header.Set(xForwardProto, scheme)
	}

	req.Header.Set(xCfTrusted, "yes")
	req.Header.Set(xForwardFor, clientIP.String())
	req.Header.Set(xRealIP, clientIP.String())
	r.next.ServeHTTP(rw, req)
}

// serveDanger passes on a request whose Cloudflare headers are malformed,
// after removing every header that could carry a spoofed client address.
func (r *RealIPOverWriter) serveDanger(rw http.ResponseWriter, req *http.Request, remoteIP net.IP) {
	req.Header.Set(xCfTrusted, "danger")
	req.Header.Del(cfVisitor)
	req.Header.Del(cfConnectingIP)
	req.Header.Del(xForwardFor)
	req.Header.Set(xRealIP, remoteIP.String())
	r.next.ServeHTTP(rw, req)
}

func parseVisitor(value string) (string, bool) {
	var visitor CFVisitorHeader
	if err := json.Unmarshal([]byte(value), &visitor); err != nil {
		return "", false
	}
	switch visitor.Scheme {
	case "http", "https":
		return visitor.Scheme, true
	default:
		return "", false
	}
}

func containsIP(nets []*net.IPNet, ip net.IP) bool {
	for _, ipNet := range nets {
		if ipNet.Contains(ip) {
			return true
		}
	}
	return false
}

// Stores are shared by every middleware instance with the same API URL and
// refresh interval, so configuration reloads neither refetch the ranges nor
// start another refresh goroutine.
var (
	storesMu sync.Mutex
	stores   = map[string]*ipstore{}
)

type ipstore struct {
	cfAPI    string
	interval time.Duration
	cidrs    atomic.Value // []*net.IPNet
}

func getStore(url string, interval time.Duration) (*ipstore, error) {
	key := url + "|" + interval.String()

	storesMu.Lock()
	defer storesMu.Unlock()

	if s, ok := stores[key]; ok {
		return s, nil
	}

	s := &ipstore{cfAPI: url, interval: interval}
	fallback, err := parseCIDRs(fallbackCIDRs)
	if err != nil {
		return nil, fmt.Errorf("failed to parse built-in IP ranges: %w", err)
	}
	s.cidrs.Store(fallback)

	ok := true
	if err := s.update(); err != nil {
		log.Printf("cloudflarewarp: failed to fetch Cloudflare IP ranges, using built-in list: %v", err)
		ok = false
	}

	go s.refreshLoop(ok)
	stores[key] = s
	return s, nil
}

// refreshLoop updates the ranges every interval. After a failure it retries
// sooner, backing off up to the interval.
func (s *ipstore) refreshLoop(lastOK bool) {
	wait := s.interval
	if !lastOK {
		wait = retryMin
	}

	timer := time.NewTimer(wait)
	defer timer.Stop()

	for range timer.C {
		if err := s.update(); err != nil {
			log.Printf("cloudflarewarp: failed to update Cloudflare IP ranges: %v", err)
			if lastOK {
				wait = retryMin
			} else {
				wait *= 2
			}
			if wait > s.interval {
				wait = s.interval
			}
			lastOK = false
		} else {
			wait = s.interval
			lastOK = true
		}
		timer.Reset(wait)
	}
}

func (s *ipstore) Contains(ip net.IP) bool {
	cidrs, ok := s.cidrs.Load().([]*net.IPNet)
	if !ok {
		return false
	}
	return containsIP(cidrs, ip)
}

// update fetches the latest Cloudflare IP ranges. The current list is kept
// if the fetch fails.
func (s *ipstore) update() error {
	ctx, cancel := context.WithTimeout(context.Background(), httpTimeout)
	defer cancel()

	cidrs, err := s.fetch(ctx)
	if err != nil {
		return err
	}
	s.cidrs.Store(cidrs)
	return nil
}

func (s *ipstore) fetch(ctx context.Context) ([]*net.IPNet, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.cfAPI, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	res, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to execute request: %w", err)
	}
	defer func() {
		if closeErr := res.Body.Close(); closeErr != nil {
			log.Printf("cloudflarewarp: failed to close response body: %v", closeErr)
		}
	}()

	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected response status: %s", res.Status)
	}

	body, err := io.ReadAll(io.LimitReader(res.Body, maxResponseBytes))
	if err != nil {
		return nil, fmt.Errorf("failed to read response body: %w", err)
	}

	resp := CFResponse{}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("failed to unmarshal response: %w", err)
	}

	return parseResponse(resp)
}

// CFResponse is a Cloudflare API response.
type CFResponse struct {
	Result   CFResponseResult    `json:"result"`
	Success  bool                `json:"success"`
	Errors   []CFResponseMessage `json:"errors"`
	Messages []CFResponseMessage `json:"messages"`
}

// CFResponseResult is a response result.
type CFResponseResult struct {
	// IPv4CIDRs is a list of IPv4 CIDR ranges that Cloudflare uses.
	IPv4CIDRs []string `json:"ipv4_cidrs"` //nolint:tagliatelle
	// IPv6CIDRs is a list of IPv6 CIDR ranges that Cloudflare uses.
	IPv6CIDRs []string `json:"ipv6_cidrs"` //nolint:tagliatelle
	// ETag is a unique identifier for the response.
	ETag string `json:"etag"`
}

// CFResponseMessage is a response message.
type CFResponseMessage struct {
	// Code is a message code.
	Code int `json:"code"`
	// Message is a human-readable message.
	Message string `json:"message"`
}

func parseResponse(resp CFResponse) ([]*net.IPNet, error) {
	if !resp.Success {
		msgs := make([]string, 0, len(resp.Errors))
		for _, e := range resp.Errors {
			msgs = append(msgs, fmt.Sprintf("%d: %s", e.Code, e.Message))
		}
		return nil, fmt.Errorf("API reported failure: %s", strings.Join(msgs, "; "))
	}
	if len(resp.Result.IPv4CIDRs) == 0 || len(resp.Result.IPv6CIDRs) == 0 {
		return nil, errors.New("API returned an empty IP range list")
	}

	ipv4CIDRs, err := parseCIDRs(resp.Result.IPv4CIDRs)
	if err != nil {
		return nil, fmt.Errorf("failed to parse IPv4 CIDRs: %w", err)
	}
	ipv6CIDRs, err := parseCIDRs(resp.Result.IPv6CIDRs)
	if err != nil {
		return nil, fmt.Errorf("failed to parse IPv6 CIDRs: %w", err)
	}
	return append(ipv4CIDRs, ipv6CIDRs...), nil
}

// parseCIDRs parses CIDR ranges and bare IPs (as /32 or /128).
func parseCIDRs(values []string) ([]*net.IPNet, error) {
	nets := make([]*net.IPNet, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if !strings.Contains(value, "/") {
			ip := net.ParseIP(value)
			if ip == nil {
				return nil, fmt.Errorf("invalid IP address: %q", value)
			}
			bits := 128
			if ip4 := ip.To4(); ip4 != nil {
				ip, bits = ip4, 32
			}
			nets = append(nets, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
			continue
		}
		_, ipNet, err := net.ParseCIDR(value)
		if err != nil {
			return nil, fmt.Errorf("failed to parse CIDR: %w", err)
		}
		nets = append(nets, ipNet)
	}
	return nets, nil
}
