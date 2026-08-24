// Package oast provides out-of-band application security testing support:
// an interactsh client plus DBMS-specific DNS/HTTP exfiltration payloads.
//
// OOB is the technique of last resort for fully-blind injections where the
// response is byte-identical for true and false and timing is too noisy to
// trust — and it doubles as the cleanest possible proof for a report, because
// the DNS interaction is logged server-side with the payload embedded in it.
package oast

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"
)

// DefaultServers are the public interactsh instances, tried in order.
var DefaultServers = []string{"oast.pro", "oast.live", "oast.site", "oast.online", "oast.fun", "oast.me"}

// Interaction is a single received OOB callback.
type Interaction struct {
	Protocol      string `json:"protocol"`
	UniqueID      string `json:"unique-id"`
	FullID        string `json:"full-id"`
	QType         string `json:"q-type"`
	RawRequest    string `json:"raw-request"`
	RemoteAddress string `json:"remote-address"`
	Timestamp     string `json:"timestamp"`
}

// Client polls an interactsh server for interactions.
type Client struct {
	server        string
	token         string
	correlationID string
	secret        string
	privKey       *rsa.PrivateKey
	http          *http.Client
	domain        string

	mu       sync.Mutex
	seen     map[string]bool
	received []Interaction
	// static is set when the operator supplied their own collaborator domain
	// that we cannot poll (e.g. Burp Collaborator).
	static bool
}

// NewStatic builds a client for an operator-supplied domain with no polling.
// Payloads are still generated and reported; correlation is manual.
func NewStatic(domain string) *Client {
	return &Client{domain: strings.TrimPrefix(domain, "."), static: true, seen: map[string]bool{}}
}

// Static reports whether interactions must be checked by hand.
func (c *Client) Static() bool { return c.static }

// New registers with an interactsh server and returns a polling client.
// server may be empty (public servers are tried in order).
func New(ctx context.Context, server, token string, httpClient *http.Client) (*Client, error) {
	servers := DefaultServers
	if server != "" {
		servers = []string{strings.TrimPrefix(strings.TrimPrefix(server, "https://"), "http://")}
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 15 * time.Second}
	}

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("generate key: %w", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("marshal public key: %w", err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})

	var lastErr error
	for _, srv := range servers {
		c := &Client{
			server:        srv,
			token:         token,
			correlationID: randomID(20),
			secret:        uuidV4(),
			privKey:       priv,
			http:          httpClient,
			seen:          map[string]bool{},
		}
		body, _ := json.Marshal(map[string]string{
			"public-key":     base64.StdEncoding.EncodeToString(pubPEM),
			"secret-key":     c.secret,
			"correlation-id": c.correlationID,
		})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			"https://"+srv+"/register", bytes.NewReader(body))
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", token)
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("%s: register returned HTTP %d", srv, resp.StatusCode)
			continue
		}
		c.domain = c.correlationID + randomID(13) + "." + srv
		return c, nil
	}
	return nil, fmt.Errorf("no interactsh server available: %w", lastErr)
}

// Domain returns the base OOB domain payloads should target.
func (c *Client) Domain() string { return c.domain }

// Subdomain returns a per-probe label prefixed onto the OOB domain so several
// concurrent probes can be told apart.
func (c *Client) Subdomain(label string) string {
	label = sanitizeLabel(label)
	if label == "" {
		return c.domain
	}
	return label + "." + c.domain
}

// Poll fetches and decrypts pending interactions, returning only new ones.
func (c *Client) Poll(ctx context.Context) ([]Interaction, error) {
	if c.static {
		return nil, nil
	}
	url := fmt.Sprintf("https://%s/poll?id=%s&secret=%s", c.server, c.correlationID, c.secret)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	if c.token != "" {
		req.Header.Set("Authorization", c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("poll returned HTTP %d", resp.StatusCode)
	}
	var payload struct {
		Data   []string `json:"data"`
		AESKey string   `json:"aes_key"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return nil, fmt.Errorf("decode poll: %w", err)
	}
	if len(payload.Data) == 0 {
		return nil, nil
	}
	key, err := c.decryptKey(payload.AESKey)
	if err != nil {
		return nil, err
	}

	var fresh []Interaction
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, item := range payload.Data {
		plain, err := decryptMessage(key, item)
		if err != nil {
			continue
		}
		var in Interaction
		if err := json.Unmarshal(plain, &in); err != nil {
			continue
		}
		fp := in.UniqueID + in.Protocol + in.Timestamp + in.RemoteAddress
		if c.seen[fp] {
			continue
		}
		c.seen[fp] = true
		c.received = append(c.received, in)
		fresh = append(fresh, in)
	}
	return fresh, nil
}

// WaitFor polls until an interaction whose full ID contains label arrives, or
// the timeout expires. Returns the matching interactions (possibly empty).
func (c *Client) WaitFor(ctx context.Context, label string, timeout time.Duration) []Interaction {
	if c.static {
		return nil
	}
	label = strings.ToLower(sanitizeLabel(label))
	deadline := time.Now().Add(timeout)
	interval := 1500 * time.Millisecond
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(interval):
		}
		fresh, err := c.Poll(ctx)
		if err != nil {
			continue
		}
		if label == "" && len(fresh) > 0 {
			return fresh
		}
		var match []Interaction
		for _, in := range fresh {
			if strings.Contains(strings.ToLower(in.FullID), label) ||
				strings.Contains(strings.ToLower(in.RawRequest), label) {
				match = append(match, in)
			}
		}
		if len(match) > 0 {
			return match
		}
	}
	return nil
}

// All returns every interaction received so far.
func (c *Client) All() []Interaction {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]Interaction, len(c.received))
	copy(out, c.received)
	return out
}

func (c *Client) decryptKey(encoded string) ([]byte, error) {
	ct, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("decode aes key: %w", err)
	}
	key, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, c.privKey, ct, nil)
	if err != nil {
		return nil, fmt.Errorf("decrypt aes key: %w", err)
	}
	return key, nil
}

func decryptMessage(key []byte, encoded string) ([]byte, error) {
	ct, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if len(ct) < aes.BlockSize {
		return nil, fmt.Errorf("ciphertext too short")
	}
	iv := ct[:aes.BlockSize]
	out := make([]byte, len(ct)-aes.BlockSize)
	cipher.NewCFBDecrypter(block, iv).XORKeyStream(out, ct[aes.BlockSize:])
	return out, nil
}

const idAlphabet = "abcdefghijklmnopqrstuvwxyz0123456789"

func randomID(n int) string {
	b := make([]byte, n)
	for i := range b {
		idx, err := rand.Int(rand.Reader, big.NewInt(int64(len(idAlphabet))))
		if err != nil {
			b[i] = idAlphabet[i%len(idAlphabet)]
			continue
		}
		b[i] = idAlphabet[idx.Int64()]
	}
	return string(b)
}

func uuidV4() string {
	var b [16]byte
	if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
		return randomID(32)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// sanitizeLabel keeps a DNS-safe label.
func sanitizeLabel(s string) string {
	var sb strings.Builder
	for i := 0; i < len(s) && sb.Len() < 40; i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-':
			sb.WriteByte(c)
		case c >= 'A' && c <= 'Z':
			sb.WriteByte(c + 32)
		}
	}
	return sb.String()
}
