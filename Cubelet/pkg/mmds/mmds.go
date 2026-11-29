// Copyright (c) 2026 Tencent Inc.
// SPDX-License-Identifier: Apache-2.0
//

// Package mmds serves a Firecracker MMDS (v2) compatible metadata endpoint to
// sandbox guests.
//
// E2B envd reads accessTokenHash from it to decide whether an /init that
// replaces its current access token is authorized. The datapath rewrites guest
// connections to 169.254.169.254:80 into this server and SNATs their source to
// the sandbox-assigned IP, so the peer address identifies the sandbox.
package mmds

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/tencentcloud/CubeSandbox/Cubelet/pkg/log"
)

const (
	tokenPath     = "/latest/api/token"
	ttlHeader     = "X-metadata-token-ttl-seconds"
	tokenHeader   = "X-metadata-token"
	maxTTLSeconds = 21600

	sessionMACLen = sha256.Size
	sessionLen    = 8 + sessionMACLen
)

// Entry is the metadata one sandbox sees.
type Entry struct {
	SandboxID  string
	TemplateID string
	// AccessTokenHash is the lowercase hex SHA-512 of the envd access token;
	// empty when the sandbox has none.
	AccessTokenHash string
}

// HashAccessToken returns the accessTokenHash envd compares against: the
// lowercase hex SHA-512 of the token.
func HashAccessToken(token string) string {
	if token == "" {
		return ""
	}
	sum := sha512.Sum512([]byte(token))
	return hex.EncodeToString(sum[:])
}

// Registry maps a sandbox IP to its metadata.
type Registry struct {
	mu   sync.RWMutex
	byIP map[string]Entry
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{byIP: make(map[string]Entry)}
}

// Set publishes e for ip, replacing whatever was there: a sandbox IP has one
// owner at a time, and the newest create/resume owns it.
func (r *Registry) Set(ip string, e Entry) {
	if r == nil || ip == "" {
		return
	}
	r.mu.Lock()
	r.byIP[ip] = e
	r.mu.Unlock()
}

// Delete removes ip only while sandboxID still owns it, so a late cleanup of
// an old sandbox cannot drop the entry of the sandbox that reused its IP.
func (r *Registry) Delete(ip, sandboxID string) {
	if r == nil || ip == "" {
		return
	}
	r.mu.Lock()
	if cur, ok := r.byIP[ip]; ok && cur.SandboxID == sandboxID {
		delete(r.byIP, ip)
	}
	r.mu.Unlock()
}

// Lookup returns the metadata published for ip.
func (r *Registry) Lookup(ip string) (Entry, bool) {
	if r == nil {
		return Entry{}, false
	}
	r.mu.RLock()
	e, ok := r.byIP[ip]
	r.mu.RUnlock()
	return e, ok
}

var defaultRegistry = NewRegistry()

// Default is the process-wide registry served by Start.
func Default() *Registry { return defaultRegistry }

// Server answers MMDS v2 requests from a Registry.
type Server struct {
	reg *Registry
	key []byte
	now func() time.Time
}

// NewServer returns a server with a fresh session-token key. Session tokens
// do not survive a restart; envd simply asks for a new one.
func NewServer(reg *Registry) (*Server, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("generate mmds session key: %w", err)
	}
	return &Server{reg: reg, key: key, now: time.Now}, nil
}

func (s *Server) mac(ip string, expiry uint64) []byte {
	m := hmac.New(sha256.New, s.key)
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], expiry)
	m.Write(b[:])
	m.Write([]byte(ip))
	return m.Sum(nil)
}

// issue returns a session token bound to ip that expires after ttl.
func (s *Server) issue(ip string, ttl time.Duration) string {
	expiry := uint64(s.now().Add(ttl).Unix())
	buf := make([]byte, 8, sessionLen)
	binary.BigEndian.PutUint64(buf, expiry)
	buf = append(buf, s.mac(ip, expiry)...)
	return base64.RawURLEncoding.EncodeToString(buf)
}

func (s *Server) valid(ip, token string) bool {
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(raw) != sessionLen {
		return false
	}
	expiry := binary.BigEndian.Uint64(raw[:8])
	if int64(expiry) <= s.now().Unix() {
		return false
	}
	return hmac.Equal(raw[8:], s.mac(ip, expiry))
}

type metadata struct {
	InstanceID      string `json:"instanceID"`
	EnvID           string `json:"envID"`
	Address         string `json:"address"`
	AccessTokenHash string `json:"accessTokenHash"`
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		http.Error(w, "bad remote address", http.StatusBadRequest)
		return
	}
	// Like Firecracker, refuse anything that looks proxied: a guest process
	// relaying requests on someone else's behalf must not mint tokens.
	if r.Header.Get("X-Forwarded-For") != "" {
		http.Error(w, "forwarded requests are not allowed", http.StatusBadRequest)
		return
	}
	if r.URL.Path == tokenPath {
		s.serveToken(w, r, ip)
		return
	}
	s.serveMetadata(w, r, ip)
}

func (s *Server) serveToken(w http.ResponseWriter, r *http.Request, ip string) {
	if r.Method != http.MethodPut {
		w.Header().Set("Allow", http.MethodPut)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ttl, err := strconv.Atoi(r.Header.Get(ttlHeader))
	if err != nil || ttl < 1 || ttl > maxTTLSeconds {
		http.Error(w, "invalid "+ttlHeader, http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	_, _ = w.Write([]byte(s.issue(ip, time.Duration(ttl)*time.Second)))
}

func (s *Server) serveMetadata(w http.ResponseWriter, r *http.Request, ip string) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.valid(ip, r.Header.Get(tokenHeader)) {
		http.Error(w, "mmds token not valid", http.StatusUnauthorized)
		return
	}
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	e, ok := s.reg.Lookup(ip)
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(metadata{
		InstanceID:      e.SandboxID,
		EnvID:           e.TemplateID,
		AccessTokenHash: e.AccessTokenHash,
	})
}

// Start listens on addr and serves the default registry in the background.
// The listen happens synchronously so a bind failure is reported to the caller.
func Start(addr string) (*http.Server, error) {
	srv, err := NewServer(defaultRegistry)
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp4", addr)
	if err != nil {
		return nil, fmt.Errorf("listen mmds on %s: %w", addr, err)
	}
	hs := &http.Server{
		Handler:           srv,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    8 << 10,
	}
	go func() {
		if err := hs.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.L.Errorf("mmds server on %s stopped: %v", addr, err)
		}
	}()
	return hs, nil
}
