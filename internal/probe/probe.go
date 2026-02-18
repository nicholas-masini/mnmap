package probe

import (
	"bufio"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/nicholas-masini/mnmap/internal/store"
)

const probeTimeout = 3 * time.Second
const maxBannerBytes = 256

// RunProbe attempts a minimal probe on an open port connection.
// Returns a fingerprint if applicable, or nil.
func RunProbe(ip string, port int, conn net.Conn) *store.Fingerprint {
	switch {
	case port == 443 || port == 8443:
		return probeTLS(ip, port)
	case port == 80 || port == 8080:
		return probeHTTP(ip, port)
	case port == 22:
		return probeSSH(conn)
	default:
		return nil
	}
}

func probeTLS(ip string, port int) *store.Fingerprint {
	addr := fmt.Sprintf("%s:%d", ip, port)
	conn, err := tls.DialWithDialer(
		&net.Dialer{Timeout: probeTimeout},
		"tcp", addr,
		&tls.Config{InsecureSkipVerify: true},
	)
	if err != nil {
		return nil
	}
	defer conn.Close()

	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return nil
	}

	cert := state.PeerCertificates[0]
	data := map[string]interface{}{
		"cn":        cert.Subject.CommonName,
		"sans":      cert.DNSNames,
		"not_after": cert.NotAfter.Format(time.RFC3339),
		"issuer":    cert.Issuer.CommonName,
	}

	jsonBytes, _ := json.Marshal(data)
	return &store.Fingerprint{
		Kind:     "tls",
		DataJSON: string(jsonBytes),
	}
}

func probeHTTP(ip string, port int) *store.Fingerprint {
	scheme := "http"
	addr := fmt.Sprintf("%s:%d", ip, port)
	url := fmt.Sprintf("%s://%s/", scheme, addr)

	client := &http.Client{
		Timeout: probeTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse // don't follow redirects
		},
	}

	resp, err := client.Head(url)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()

	data := map[string]interface{}{
		"status_code": resp.StatusCode,
		"server":      resp.Header.Get("Server"),
	}
	if loc := resp.Header.Get("Location"); loc != "" {
		data["location"] = loc
	}

	jsonBytes, _ := json.Marshal(data)
	return &store.Fingerprint{
		Kind:     "http",
		DataJSON: string(jsonBytes),
	}
}

func probeSSH(conn net.Conn) *store.Fingerprint {
	if conn == nil {
		return nil
	}
	conn.SetReadDeadline(time.Now().Add(probeTimeout))
	reader := bufio.NewReader(conn)
	line, err := reader.ReadString('\n')
	if err != nil && len(line) == 0 {
		return nil
	}

	banner := strings.TrimSpace(line)
	if len(banner) > maxBannerBytes {
		banner = banner[:maxBannerBytes]
	}

	data := map[string]interface{}{
		"banner": banner,
	}

	jsonBytes, _ := json.Marshal(data)
	return &store.Fingerprint{
		Kind:     "ssh",
		DataJSON: string(jsonBytes),
	}
}
