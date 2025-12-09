// See https://www.iana.org/assignments/tls-parameters/tls-parameters.xml
package sniffer

import (
	"crypto/tls"
	"fmt"
)

// TLSVersionToString converts a TLS version constant to a readable string
func TLSVersionToString(version uint16) string {
	switch version {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	//nolint:staticcheck // SA1019: We need to detect deprecated SSL 3.0 for security analysis
	case tls.VersionSSL30:
		return "SSL 3.0"
	default:
		return fmt.Sprintf("Unknown (0x%04x)", version)
	}
}

// GetImplementedCipherSuites returns cipher suites supported by the specified TLS version.
// The tlsVersion parameter should be a TLS version constant (e.g., tls.VersionTLS12, tls.VersionTLS13).
// If tlsVersion is 0, all implemented cipher suites are returned.
func GetImplementedCipherSuites(tlsVersion uint16) []*CipherSuite {
	tlsSuites := tls.CipherSuites()
	cipherSuites := make([]*CipherSuite, 0, len(tlsSuites))

	for _, suite := range tlsSuites {
		// If tlsVersion is 0, include all cipher suites
		if tlsVersion == 0 {
			cipherSuites = append(cipherSuites, &CipherSuite{
				ID:                suite.ID,
				Name:              suite.Name,
				SupportedVersions: suite.SupportedVersions,
				Insecure:          suite.Insecure,
			})
			continue
		}

		// Check if the cipher suite supports the specified TLS version
		supportsVersion := false
		for _, version := range suite.SupportedVersions {
			if version == tlsVersion {
				supportsVersion = true
				break
			}
		}

		if supportsVersion {
			cipherSuites = append(cipherSuites, &CipherSuite{
				ID:                suite.ID,
				Name:              suite.Name,
				SupportedVersions: suite.SupportedVersions,
				Insecure:          suite.Insecure,
			})
		}
	}

	return cipherSuites
}
