package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/ghays/tlsniffer/internal/sniffer"
)

func TestTLSServer(t *testing.T) {
	port := 8080
	sslPort := 8443

	handler := http.NewServeMux()
	handler.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if _, err := w.Write([]byte("Hello, World!")); err != nil {
			t.Logf("error writing response: %v", err)
		}
	})

	// HTTP Server
	httpServer := &http.Server{
		Addr:    fmt.Sprintf(":%d", port),
		Handler: handler,
	}

	go func() {
		slog.Info("HTTP server starting", "port", port)
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			t.Errorf("(HTTP) error listening to port: %v", err)
		}
	}()

	caCertFile, err := os.ReadFile("ca.pem")
	if err != nil {
		t.Fatalf("error reading CA certificate: %v", err)
	}
	caCertPool := x509.NewCertPool()
	caCertPool.AppendCertsFromPEM(caCertFile)

	// Create the TLS Config with the CA pool and enable Client certificate validation
	tlsConfig := &tls.Config{
		ClientCAs:                caCertPool,
		ClientAuth:               tls.RequireAndVerifyClientCert,
		MinVersion:               tls.VersionTLS12,
		CurvePreferences:         []tls.CurveID{tls.CurveP521, tls.CurveP384, tls.CurveP256},
		PreferServerCipherSuites: true,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
			tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_RSA_WITH_AES_256_CBC_SHA,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		},
	}

	// HTTPS Server
	httpsServer := &http.Server{
		Addr:      fmt.Sprintf(":%d", sslPort),
		Handler:   handler,
		TLSConfig: tlsConfig,
	}

	// Start HTTPS server in a goroutine
	go func() {
		slog.Info("HTTPS server starting", "port", sslPort)
		if err := httpsServer.ListenAndServeTLS("server.pem", "server.key"); err != nil && err != http.ErrServerClosed {
			t.Errorf("(HTTPS) error listening to port: %v", err)
		}
	}()

	// Give servers time to start
	time.Sleep(100 * time.Millisecond)

	// Get and print TLS protocol version
	version, err := sniffer.GetTLSProtocolVersion(httpsServer)
	if err != nil {
		t.Fatalf("Error getting TLS protocol version: %v", err)
	}

	versionStr := sniffer.TLSVersionToString(version)
	slog.Info("TLS Protocol Version", "version", versionStr, "hex", fmt.Sprintf("0x%04x", version))

	// Verify TLS version is 1.2 or greater
	if version < tls.VersionTLS12 {
		t.Fatalf("TLS version %s (0x%04x) is less than TLS 1.2 (0x%04x)", versionStr, version, tls.VersionTLS12)
	}
	slog.Info("TLS version verified", "version", versionStr, "requirement", "TLS 1.2 minimum")

	// Get and print cipher suites
	cipherSuites, err := sniffer.GetCipherSuites(httpsServer.TLSConfig)
	if err != nil {
		t.Fatalf("Error getting cipher suites: %v", err)
	}

	if len(cipherSuites) > 0 {
		slog.Info("Configured Cipher Suites", "count", len(cipherSuites))
		for i, suite := range cipherSuites {
			slog.Info("Cipher Suite", "index", i+1, "name", sniffer.CipherSuiteToString(suite), "hex", fmt.Sprintf("0x%04x", suite))
		}
	} else {
		slog.Info("Using default cipher suites")
	}

	// Get implemented cipher suites for TLS 1.2
	implementedSuites := sniffer.GetImplementedCipherSuites(tls.VersionTLS12)
	slog.Info("Implemented TLS 1.2 Cipher Suites", "count", len(implementedSuites))
	for i, suite := range implementedSuites {
		slog.Info("Implemented Cipher Suite", "index", i+1, "name", suite.Name, "hex", fmt.Sprintf("0x%04x", suite.ID))
	}

	// Run for 5 seconds
	slog.Info("Running test for 5 seconds...")
	time.Sleep(5 * time.Second)

	// Graceful shutdown
	slog.Info("Shutting down servers...")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := httpServer.Shutdown(ctx); err != nil {
		t.Errorf("HTTP server shutdown error: %v", err)
	}

	if err := httpsServer.Shutdown(ctx); err != nil {
		t.Errorf("HTTPS server shutdown error: %v", err)
	}

	slog.Info("Test completed successfully")
}

func TestTLSServerSocket(t *testing.T) {
	sslPort := 8443

	// Load server certificate and key
	cert, err := tls.LoadX509KeyPair("server.pem", "server.key")
	if err != nil {
		t.Fatalf("failed to load server certificate: %v", err)
	}

	// Create TLS configuration
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}

	// Create TLS listener
	listener, err := tls.Listen("tcp", fmt.Sprintf(":%d", sslPort), tlsConfig)
	if err != nil {
		t.Fatalf("failed to create TLS listener: %v", err)
	}

	// Start server in goroutine
	go func() {
		slog.Info("TLS socket server starting", "port", sslPort)
		for {
			conn, err := listener.Accept()
			if err != nil {
				// Expected error when listener is closed
				if opErr, ok := err.(*net.OpError); ok && opErr.Err.Error() == "use of closed network connection" {
					slog.Info("listener closed, stopping accept loop")
					return
				}
				slog.Error("error accepting connection", "error", err)
				return
			}

			// Handle connection in a separate goroutine
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()

				// Read data from client
				buf := make([]byte, 1024)
				n, err := c.Read(buf)
				if err != nil {
					// EOF is expected when client closes connection normally
					if err.Error() != "EOF" {
						slog.Error("error reading from connection", "error", err)
					}
					return
				}

				slog.Info("received data", "bytes", n, "data", string(buf[:n]))

				// Echo response
				_, err = c.Write([]byte("Hello from TLS server\n"))
				if err != nil {
					slog.Error("error writing to connection", "error", err)
				}
			}(conn)
		}
	}()

	// Give server time to start
	time.Sleep(100 * time.Millisecond)
	slog.Info("TLS socket server is listening", "port", sslPort)

	// Get TLS version from listener config
	listenerVersion, err := sniffer.GetTLSVersionFromListener(listener, tlsConfig)
	if err != nil {
		t.Fatalf("Error getting TLS protocol version from listener: %v", err)
	}

	listenerVersionStr := sniffer.TLSVersionToString(listenerVersion)
	slog.Info("TLS Protocol Version (from listener config)", "version", listenerVersionStr, "hex", fmt.Sprintf("0x%04x", listenerVersion))

	// Verify TLS version is 1.2 or greater
	if listenerVersion < tls.VersionTLS12 {
		t.Fatalf("TLS version %s (0x%04x) is less than TLS 1.2 (0x%04x)", listenerVersionStr, listenerVersion, tls.VersionTLS12)
	}
	slog.Info("TLS version verified (listener config)", "version", listenerVersionStr, "requirement", "TLS 1.2 minimum")

	// Test connection to get actual negotiated TLS version
	testConn, err := tls.Dial("tcp", fmt.Sprintf("localhost:%d", sslPort), &tls.Config{
		InsecureSkipVerify: true,
	})
	if err != nil {
		t.Fatalf("failed to connect to TLS server: %v", err)
	}

	// Get TLS version from the connection
	connVersion, err := sniffer.GetTLSVersionFromConn(testConn)
	if err != nil {
		if closeErr := testConn.Close(); closeErr != nil {
			t.Errorf("failed to close connection: %v", closeErr)
		}
		t.Fatalf("Error getting TLS protocol version from connection: %v", err)
	}

	connVersionStr := sniffer.TLSVersionToString(connVersion)
	slog.Info("TLS Protocol Version (from connection)", "version", connVersionStr, "hex", fmt.Sprintf("0x%04x", connVersion))

	// Verify TLS version is 1.2 or greater
	if connVersion < tls.VersionTLS12 {
		if closeErr := testConn.Close(); closeErr != nil {
			t.Errorf("failed to close connection: %v", closeErr)
		}
		t.Fatalf("TLS version %s (0x%04x) is less than TLS 1.2 (0x%04x)", connVersionStr, connVersion, tls.VersionTLS12)
	}
	slog.Info("TLS version verified (connection)", "version", connVersionStr, "requirement", "TLS 1.2 minimum")

	// Send some data to avoid EOF error on server side
	_, err = testConn.Write([]byte("test message\n"))
	if err != nil {
		if closeErr := testConn.Close(); closeErr != nil {
			t.Errorf("failed to close connection: %v", closeErr)
		}
		t.Errorf("failed to write to server: %v", err)
	}

	// Read response
	buf := make([]byte, 1024)
	n, err := testConn.Read(buf)
	if err != nil {
		if closeErr := testConn.Close(); closeErr != nil {
			t.Errorf("failed to close connection: %v", closeErr)
		}
		t.Errorf("failed to read from server: %v", err)
	} else {
		slog.Info("received response from server", "bytes", n, "data", string(buf[:n]))
	}

	// Close test connection
	if err := testConn.Close(); err != nil {
		t.Errorf("failed to close connection: %v", err)
	}

	// Run for 5 seconds
	slog.Info("Running test for 5 seconds...")
	time.Sleep(5 * time.Second)

	// Close listener
	if err := listener.Close(); err != nil {
		t.Errorf("error closing listener: %v", err)
	}

	slog.Info("TLS socket server test completed")
}
