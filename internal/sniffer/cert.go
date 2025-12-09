package sniffer

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"net/url"
	"os"
)

// GetIssuer extracts the issuer information from an X.509 certificate
func GetIssuer(cert *x509.Certificate) (pkix.Name, error) {
	if cert == nil {
		return pkix.Name{}, fmt.Errorf("certificate is nil")
	}
	return cert.Issuer, nil
}

// GetSubject extracts the subject information from an X.509 certificate
func GetSubject(cert *x509.Certificate) (pkix.Name, error) {
	if cert == nil {
		return pkix.Name{}, fmt.Errorf("certificate is nil")
	}
	return cert.Subject, nil
}

// GetSANList extracts the Subject Alternative Names (SAN) list from an X.509 certificate
// Returns DNS names, email addresses, IP addresses, and URIs
func GetSANList(cert *x509.Certificate) (map[string][]string, error) {
	if cert == nil {
		return nil, fmt.Errorf("certificate is nil")
	}

	sanList := make(map[string][]string)

	// DNS Names
	if len(cert.DNSNames) > 0 {
		sanList["DNSNames"] = cert.DNSNames
	}

	// Email Addresses
	if len(cert.EmailAddresses) > 0 {
		sanList["EmailAddresses"] = cert.EmailAddresses
	}

	// IP Addresses
	if len(cert.IPAddresses) > 0 {
		ipStrings := make([]string, len(cert.IPAddresses))
		for i, ip := range cert.IPAddresses {
			ipStrings[i] = ip.String()
		}
		sanList["IPAddresses"] = ipStrings
	}

	// URIs
	if len(cert.URIs) > 0 {
		uriStrings := make([]string, len(cert.URIs))
		for i, uri := range cert.URIs {
			uriStrings[i] = uri.String()
		}
		sanList["URIs"] = uriStrings
	}

	return sanList, nil
}

// LoadCertificateFromFile loads an X.509 certificate from a PEM-encoded file
func LoadCertificateFromFile(filePath string) (*x509.Certificate, error) {
	if filePath == "" {
		return nil, fmt.Errorf("file path is empty")
	}

	// Read the file
	certPEM, err := os.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("failed to read certificate file: %w", err)
	}

	// Decode PEM block
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil, fmt.Errorf("failed to decode PEM block from file")
	}

	// Parse the certificate
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse certificate: %w", err)
	}

	return cert, nil
}

// LoadCertificateFromURL loads an X.509 certificate from a remote server via TLS connection
func LoadCertificateFromURL(urlStr string) (*x509.Certificate, error) {
	if urlStr == "" {
		return nil, fmt.Errorf("URL is empty")
	}

	// Parse the URL
	u, err := url.Parse(urlStr)
	if err != nil {
		return nil, fmt.Errorf("failed to parse URL: %w", err)
	}

	// Ensure it's an HTTPS URL
	if u.Scheme != "https" {
		return nil, fmt.Errorf("URL must use HTTPS scheme, got: %s", u.Scheme)
	}

	// Determine the host and port
	host := u.Host
	if u.Port() == "" {
		host = host + ":443"
	}

	// Establish TLS connection
	conn, err := tls.Dial("tcp", host, &tls.Config{
		InsecureSkipVerify: false, // Verify the certificate by default
	})
	if err != nil {
		return nil, fmt.Errorf("failed to establish TLS connection: %w", err)
	}
	defer func() { _ = conn.Close() }()

	// Get the peer certificates
	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return nil, fmt.Errorf("no certificates received from server")
	}

	// Return the first certificate (leaf certificate)
	return certs[0], nil
}

// LoadCertificateFromURLInsecure loads an X.509 certificate from a remote server
// without verifying the certificate chain (useful for testing or self-signed certificates)
func LoadCertificateFromURLInsecure(urlStr string) (*x509.Certificate, error) {
	if urlStr == "" {
		return nil, fmt.Errorf("URL is empty")
	}

	// Parse the URL
	u, err := url.Parse(urlStr)
	if err != nil {
		return nil, fmt.Errorf("failed to parse URL: %w", err)
	}

	// Ensure it's an HTTPS URL
	if u.Scheme != "https" {
		return nil, fmt.Errorf("URL must use HTTPS scheme, got: %s", u.Scheme)
	}

	// Determine the host and port
	host := u.Host
	if u.Port() == "" {
		host = host + ":443"
	}

	// Establish TLS connection with certificate verification disabled
	conn, err := tls.Dial("tcp", host, &tls.Config{
		InsecureSkipVerify: true,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to establish TLS connection: %w", err)
	}
	defer func() { _ = conn.Close() }()

	// Get the peer certificates
	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return nil, fmt.Errorf("no certificates received from server")
	}

	// Return the first certificate (leaf certificate)
	return certs[0], nil
}
