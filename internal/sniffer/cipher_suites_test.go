package sniffer

import (
	"crypto/tls"
	"testing"
)

func TestTLSVersionToString(t *testing.T) {
	tests := []struct {
		name     string
		version  uint16
		expected string
	}{
		{"TLS 1.0", tls.VersionTLS10, "TLS 1.0"},
		{"TLS 1.1", tls.VersionTLS11, "TLS 1.1"},
		{"TLS 1.2", tls.VersionTLS12, "TLS 1.2"},
		{"TLS 1.3", tls.VersionTLS13, "TLS 1.3"},
		//nolint:staticcheck // SA1019: We need to detect deprecated SSL 3.0 for security analysis
		{"SSL 3.0", tls.VersionSSL30, "SSL 3.0"},
		{"Unknown version", uint16(0x9999), "Unknown (0x9999)"},
		{"Zero version", uint16(0), "Unknown (0x0000)"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := TLSVersionToString(tt.version)
			if result != tt.expected {
				t.Errorf("TLSVersionToString(%d) = %q, want %q", tt.version, result, tt.expected)
			}
		})
	}
}

func TestGetImplementedCipherSuites_AllSuites(t *testing.T) {
	// Test with tlsVersion = 0 to get all cipher suites
	suites := GetImplementedCipherSuites(0)

	if len(suites) == 0 {
		t.Error("GetImplementedCipherSuites(0) returned empty slice, expected cipher suites")
	}

	// Verify all suites have required fields
	for _, suite := range suites {
		if suite.ID == 0 {
			t.Error("Found cipher suite with ID = 0")
		}
		if suite.Name == "" {
			t.Errorf("Cipher suite %d has empty name", suite.ID)
		}
		if len(suite.SupportedVersions) == 0 {
			t.Errorf("Cipher suite %s has no supported versions", suite.Name)
		}
	}
}

func TestGetImplementedCipherSuites_TLS12(t *testing.T) {
	suites := GetImplementedCipherSuites(tls.VersionTLS12)

	if len(suites) == 0 {
		t.Error("GetImplementedCipherSuites(TLS 1.2) returned empty slice")
	}

	// Verify all returned suites support TLS 1.2
	for _, suite := range suites {
		supportsTLS12 := false
		for _, version := range suite.SupportedVersions {
			if version == tls.VersionTLS12 {
				supportsTLS12 = true
				break
			}
		}
		if !supportsTLS12 {
			t.Errorf("Cipher suite %s doesn't support TLS 1.2 but was returned", suite.Name)
		}
	}
}

func TestGetImplementedCipherSuites_TLS13(t *testing.T) {
	suites := GetImplementedCipherSuites(tls.VersionTLS13)

	if len(suites) == 0 {
		t.Error("GetImplementedCipherSuites(TLS 1.3) returned empty slice")
	}

	// Verify all returned suites support TLS 1.3
	for _, suite := range suites {
		supportsTLS13 := false
		for _, version := range suite.SupportedVersions {
			if version == tls.VersionTLS13 {
				supportsTLS13 = true
				break
			}
		}
		if !supportsTLS13 {
			t.Errorf("Cipher suite %s doesn't support TLS 1.3 but was returned", suite.Name)
		}
	}
}

func TestGetImplementedCipherSuites_VersionComparison(t *testing.T) {
	allSuites := GetImplementedCipherSuites(0)
	tls12Suites := GetImplementedCipherSuites(tls.VersionTLS12)
	tls13Suites := GetImplementedCipherSuites(tls.VersionTLS13)

	// All suites should be >= version-specific suites
	if len(allSuites) < len(tls12Suites) {
		t.Errorf("All suites (%d) should be >= TLS 1.2 suites (%d)", len(allSuites), len(tls12Suites))
	}
	if len(allSuites) < len(tls13Suites) {
		t.Errorf("All suites (%d) should be >= TLS 1.3 suites (%d)", len(allSuites), len(tls13Suites))
	}

	// Both TLS 1.2 and TLS 1.3 should have at least some suites
	if len(tls12Suites) == 0 {
		t.Error("Expected TLS 1.2 to have some cipher suites")
	}
	if len(tls13Suites) == 0 {
		t.Error("Expected TLS 1.3 to have some cipher suites")
	}
}

func TestGetImplementedCipherSuites_UnknownVersion(t *testing.T) {
	// Test with a version that likely has no cipher suites
	suites := GetImplementedCipherSuites(0x9999)

	// Should return empty slice for unsupported version
	if len(suites) != 0 {
		t.Errorf("GetImplementedCipherSuites(0x9999) returned %d suites, expected 0", len(suites))
	}
}

func TestGetImplementedCipherSuites_ReturnType(t *testing.T) {
	suites := GetImplementedCipherSuites(0)

	// Verify the return type is correct
	if suites == nil {
		t.Error("GetImplementedCipherSuites returned nil, expected non-nil slice")
	}

	// Verify each element is properly initialized
	for i, suite := range suites {
		if suite == nil {
			t.Errorf("Cipher suite at index %d is nil", i)
		}
	}
}
