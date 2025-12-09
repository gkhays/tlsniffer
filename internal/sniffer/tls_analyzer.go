package sniffer

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
)

// Sniffer handles TLS sniffing operations
type Sniffer struct {
	// Add fields as needed
}

// GetTLSProtocolVersion extracts the TLS protocol version from an http.Server
func GetTLSProtocolVersion(server *http.Server) (uint16, error) {
	if server == nil {
		return 0, fmt.Errorf("server is nil")
	}

	if server.TLSConfig == nil {
		return 0, fmt.Errorf("TLS config is not set")
	}

	// Get MinVersion or default to TLS 1.0
	minVersion := server.TLSConfig.MinVersion
	if minVersion == 0 {
		minVersion = tls.VersionTLS10
	}

	// Reject SSL 3.0
	if minVersion == tls.VersionSSL30 {
		return 0, fmt.Errorf("SSL 3.0 is not supported due to security vulnerabilities")
	}

	return minVersion, nil
}

// GetTLSVersionFromListener extracts the TLS protocol version from a TLS listener's configuration
// Note: Since net.Listener is an interface and tls.Listen returns a listener with an unexported concrete type,
// we cannot directly access the TLS config. Instead, accept a tls.Config parameter along with the listener.
func GetTLSVersionFromListener(listener net.Listener, tlsConfig *tls.Config) (uint16, error) {
	if listener == nil {
		return 0, fmt.Errorf("listener is nil")
	}

	if tlsConfig == nil {
		return 0, fmt.Errorf("TLS config is nil")
	}

	// Get MinVersion or default to TLS 1.0
	minVersion := tlsConfig.MinVersion
	if minVersion == 0 {
		minVersion = tls.VersionTLS10
	}

	// Reject SSL 3.0
	if minVersion == tls.VersionSSL30 {
		return 0, fmt.Errorf("SSL 3.0 is not supported due to security vulnerabilities")
	}

	return minVersion, nil
}

// GetTLSVersionFromConn extracts the TLS protocol version from a net.Conn
func GetTLSVersionFromConn(conn net.Conn) (uint16, error) {
	if conn == nil {
		return 0, fmt.Errorf("connection is nil")
	}

	// Try to cast to *tls.Conn
	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		return 0, fmt.Errorf("connection is not a TLS connection")
	}

	// Get the connection state
	state := tlsConn.ConnectionState()

	// Reject SSL 3.0
	if state.Version == tls.VersionSSL30 {
		return 0, fmt.Errorf("SSL 3.0 is not supported due to security vulnerabilities")
	}

	return state.Version, nil
}

// GetCipherSuites retrieves the list of cipher suites from a tls.Config
func GetCipherSuites(tlsConfig *tls.Config) ([]uint16, error) {
	if tlsConfig == nil {
		return nil, fmt.Errorf("TLS config is nil")
	}

	// If CipherSuites is explicitly set, return it
	if len(tlsConfig.CipherSuites) > 0 {
		return tlsConfig.CipherSuites, nil
	}

	// If not set, return an empty slice (Go will use default cipher suites)
	return []uint16{}, nil
}

// CipherSuiteToString converts a cipher suite constant to a readable string
func CipherSuiteToString(cipherSuite uint16) string {
	switch cipherSuite {
	// TLS 1.3 cipher suites
	case tls.TLS_AES_128_GCM_SHA256:
		return "TLS_AES_128_GCM_SHA256"
	case tls.TLS_AES_256_GCM_SHA384:
		return "TLS_AES_256_GCM_SHA384"
	case tls.TLS_CHACHA20_POLY1305_SHA256:
		return "TLS_CHACHA20_POLY1305_SHA256"
	// TLS 1.2 cipher suites
	case tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:
		return "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
	case tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:
		return "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
	case tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:
		return "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"
	case tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:
		return "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"
	case tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:
		return "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"
	case tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:
		return "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"
	// Additional TLS 1.2 cipher suites
	case 0xc014:
		return "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA"
	case 0x009d:
		return "TLS_RSA_WITH_AES_256_GCM_SHA384"
	case 0x0035:
		return "TLS_RSA_WITH_AES_256_CBC_SHA"
	default:
		return fmt.Sprintf("Unknown (0x%04x)", cipherSuite)
	}
}
