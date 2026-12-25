// Wire protocol of the Wazuh 5.x agent HTTPS API (remoted, port 1517).
//
// Reference: docs/ref/modules/remoted/agent-api.yaml and https-events-api.md in
// wazuh/wazuh, and the Go client in tools/manager_benchmark/tool_simulator.
package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sync/atomic"
	"time"
)

const (
	protocolVersion = "1"
	tokenLifetime   = 60
	// Version this agent reports. The manager refuses a startup from a version
	// newer than its own, so this is pinned to the oldest 5.x release.
	agentVersion = "v5.0.0"
)

var b64 = base64.RawURLEncoding

// Identity is the record POST /enroll answers with. It is persisted verbatim.
type Identity struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	IP             string `json:"ip"`
	Key            string `json:"key"`
	ReenrollSecret string `json:"reenroll_secret,omitempty"`
}

type apiError struct {
	Status int
	Code   string
	Body   string
}

func (e *apiError) Error() string {
	return fmt.Sprintf("manager answered %d (%s): %s", e.Status, e.Code, e.Body)
}

type client struct {
	base string // scheme://host:port/prefix
	http *http.Client
	// skew is added to the local clock when minting tokens. It is learned from
	// the Date header of a stale_token answer, for hosts without an RTC.
	skew atomic.Int64
}

func newClient(base, caFile string) (*client, error) {
	pem, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("read CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("no certificate found in %s", caFile)
	}
	return &client{
		base: base,
		http: &http.Client{
			Timeout: 30 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig:     &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13},
				MaxIdleConns:        2,
				IdleConnTimeout:     90 * time.Second,
				TLSHandshakeTimeout: 15 * time.Second,
			},
		},
	}, nil
}

func (c *client) now() int64 { return time.Now().Unix() + c.skew.Load() }

func hkdfSHA256(ikm, salt, info []byte) []byte {
	extract := hmac.New(sha256.New, salt)
	extract.Write(ikm)
	expand := hmac.New(sha256.New, extract.Sum(nil))
	expand.Write(info)
	expand.Write([]byte{0x01})
	return expand.Sum(nil)
}

func signJWT(header, claims any, key []byte) (string, error) {
	h, err := json.Marshal(header)
	if err != nil {
		return "", err
	}
	cl, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	input := b64.EncodeToString(h) + "." + b64.EncodeToString(cl)
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(input))
	return input + "." + b64.EncodeToString(mac.Sum(nil)), nil
}

func newJTI() string {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		panic(err) // the kernel CSPRNG does not fail on Linux
	}
	return b64.EncodeToString(raw[:])
}

// Field order is alphabetical on purpose: the manager compares the profile
// member by member and its own signer emits them sorted.
type enrollHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
}
type enrollClaims struct {
	Exp int64  `json:"exp"`
	Iat int64  `json:"iat"`
	Jti string `json:"jti"`
	Nbf int64  `json:"nbf"`
}
type agentHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
}
type agentClaims struct {
	Exp int64  `json:"exp"`
	Iat int64  `json:"iat"`
	Iss string `json:"iss"`
	Jti string `json:"jti"`
	Nbf int64  `json:"nbf"`
	Sub string `json:"sub"`
}

// enrollBearer mints the password-mode wazuh-enroll+jwt token.
func (c *client) enrollBearer(password string) (string, error) {
	info := append([]byte("WAZUH-ENROLL-JWT-KEY"), 0x01)
	key := hkdfSHA256([]byte(password), make([]byte, 32), info)
	now := c.now()
	return signJWT(enrollHeader{"HS256", "wazuh-enroll+jwt"},
		enrollClaims{now + tokenLifetime, now, newJTI(), now}, key)
}

// agentBearer mints a wazuh-agent+jwt token. One per request.
func (c *client) agentBearer(id Identity) (string, error) {
	key, err := hex.DecodeString(id.Key)
	if err != nil || len(key) != 32 {
		return "", errors.New("agent key is not 64 hex characters")
	}
	now := c.now()
	return signJWT(agentHeader{"HS256", id.ID, "wazuh-agent+jwt"},
		agentClaims{now + tokenLifetime, now, "wazuh-agent/" + id.ID, newJTI(), now, id.ID}, key)
}

func (c *client) do(path, bearer, contentType string, body []byte) (int, []byte, http.Header, error) {
	req, err := http.NewRequest(http.MethodPost, c.base+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("protocol-version", protocolVersion)
	req.Header.Set("Authorization", "Bearer "+bearer)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, out, resp.Header, err
}

func errorFrom(status int, body []byte) *apiError {
	var doc struct {
		Error struct {
			Code json.RawMessage `json:"code"`
		} `json:"error"`
	}
	_ = json.Unmarshal(body, &doc)
	code := string(bytes.Trim(doc.Error.Code, `"`))
	if len(body) > 300 {
		body = body[:300]
	}
	return &apiError{Status: status, Code: code, Body: string(body)}
}

// enroll registers a new agent with the enrollment password.
func (c *client) enroll(password, name, groups string) (Identity, error) {
	bearer, err := c.enrollBearer(password)
	if err != nil {
		return Identity{}, err
	}
	req := map[string]string{"name": name, "version": agentVersion}
	if groups != "" {
		req["groups"] = groups
	}
	body, _ := json.Marshal(req)
	status, out, _, err := c.do("/enroll", bearer, "application/json", body)
	if err != nil {
		return Identity{}, err
	}
	if status != http.StatusOK {
		return Identity{}, errorFrom(status, out)
	}
	var id Identity
	if err := json.Unmarshal(out, &id); err != nil || id.ID == "" || id.Key == "" {
		return Identity{}, fmt.Errorf("enroll: 200 without an agent record")
	}
	return id, nil
}

// post sends one authenticated request and returns the reply body. It retries
// once after correcting the clock when the manager reports a stale token.
func (c *client) post(id Identity, path, contentType string, body []byte) ([]byte, error) {
	for attempt := 0; ; attempt++ {
		bearer, err := c.agentBearer(id)
		if err != nil {
			return nil, err
		}
		status, out, hdr, err := c.do(path, bearer, contentType, body)
		if err != nil {
			return nil, err
		}
		if status >= 200 && status < 300 {
			return out, nil
		}
		apiErr := errorFrom(status, out)
		if status == http.StatusUnauthorized && apiErr.Code == "stale_token" && attempt == 0 {
			if t, perr := http.ParseTime(hdr.Get("Date")); perr == nil {
				c.skew.Store(t.Unix() - time.Now().Unix())
				continue
			}
		}
		return nil, apiErr
	}
}
