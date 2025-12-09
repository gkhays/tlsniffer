package sniffer

import "testing"

func TestIsTLSv3Compliant(t *testing.T) {
	tests := []struct {
		name        string
		cipherSuite string
		want        bool
	}{
		{
			name:        "Valid TLS_AES_128_GCM_SHA256",
			cipherSuite: "TLS_AES_128_GCM_SHA256",
			want:        true,
		},
		{
			name:        "Valid TLS_AES_256_GCM_SHA384",
			cipherSuite: "TLS_AES_256_GCM_SHA384",
			want:        true,
		},
		{
			name:        "Valid TLS_CHACHA20_POLY1305_SHA256",
			cipherSuite: "TLS_CHACHA20_POLY1305_SHA256",
			want:        true,
		},
		{
			name:        "Valid TLS_AES_128_CCM_SHA256",
			cipherSuite: "TLS_AES_128_CCM_SHA256",
			want:        true,
		},
		{
			name:        "Valid TLS_AES_128_CCM_8_SHA256",
			cipherSuite: "TLS_AES_128_CCM_8_SHA256",
			want:        true,
		},
		{
			name:        "Invalid cipher suite - TLS 1.2 suite",
			cipherSuite: "TLS_RSA_WITH_AES_128_CBC_SHA",
			want:        false,
		},
		{
			name:        "Invalid cipher suite - empty string",
			cipherSuite: "",
			want:        false,
		},
		{
			name:        "Invalid cipher suite - random string",
			cipherSuite: "INVALID_CIPHER_SUITE",
			want:        false,
		},
		{
			name:        "Invalid cipher suite - case sensitive check",
			cipherSuite: "tls_aes_128_gcm_sha256",
			want:        false,
		},
		{
			name:        "Invalid cipher suite - partial match",
			cipherSuite: "TLS_AES_128",
			want:        false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := IsTLSv3Compliant(tt.cipherSuite)
			if got != tt.want {
				t.Errorf("IsTLSv3Compliant(%q) = %v, want %v", tt.cipherSuite, got, tt.want)
			}
		})
	}
}

func TestIsTLSv3CompliantByValue(t *testing.T) {
	tests := []struct {
		name  string
		value [2]byte
		want  bool
	}{
		{
			name:  "Valid value - TLS_AES_128_GCM_SHA256",
			value: [2]byte{0x13, 0x01},
			want:  true,
		},
		{
			name:  "Valid value - TLS_AES_256_GCM_SHA384",
			value: [2]byte{0x13, 0x02},
			want:  true,
		},
		{
			name:  "Valid value - TLS_CHACHA20_POLY1305_SHA256",
			value: [2]byte{0x13, 0x03},
			want:  true,
		},
		{
			name:  "Valid value - TLS_AES_128_CCM_SHA256",
			value: [2]byte{0x13, 0x04},
			want:  true,
		},
		{
			name:  "Valid value - TLS_AES_128_CCM_8_SHA256",
			value: [2]byte{0x13, 0x05},
			want:  true,
		},
		{
			name:  "Invalid value - TLS 1.2 cipher",
			value: [2]byte{0x00, 0x2f},
			want:  false,
		},
		{
			name:  "Invalid value - zero bytes",
			value: [2]byte{0x00, 0x00},
			want:  false,
		},
		{
			name:  "Invalid value - wrong prefix",
			value: [2]byte{0x12, 0x01},
			want:  false,
		},
		{
			name:  "Invalid value - out of range",
			value: [2]byte{0x13, 0x06},
			want:  false,
		},
		{
			name:  "Invalid value - max bytes",
			value: [2]byte{0xff, 0xff},
			want:  false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := IsTLSv3CompliantByValue(tt.value)
			if got != tt.want {
				t.Errorf("IsTLSv3CompliantByValue(%v) = %v, want %v", tt.value, got, tt.want)
			}
		})
	}
}

func TestTLS13CipherSuites(t *testing.T) {
	t.Run("Verify all cipher suites are defined", func(t *testing.T) {
		expectedCount := 5
		if len(TLS13CipherSuites) != expectedCount {
			t.Errorf("Expected %d TLS 1.3 cipher suites, got %d", expectedCount, len(TLS13CipherSuites))
		}
	})

	t.Run("Verify no duplicate values", func(t *testing.T) {
		valueMap := make(map[uint16]bool)
		for _, suite := range TLS13CipherSuites {
			if valueMap[suite.ID] {
				t.Errorf("Duplicate ID found: 0x%04x", suite.ID)
			}
			valueMap[suite.ID] = true
		}
	})

	t.Run("Verify no duplicate descriptions", func(t *testing.T) {
		descMap := make(map[string]bool)
		for _, suite := range TLS13CipherSuites {
			if descMap[suite.Name] {
				t.Errorf("Duplicate name found: %s", suite.Name)
			}
			descMap[suite.Name] = true
		}
	})

	t.Run("Verify all values have correct prefix", func(t *testing.T) {
		for _, suite := range TLS13CipherSuites {
			if suite.ID&0xFF00 != 0x1300 {
				t.Errorf("Cipher suite %s has invalid prefix: 0x%04x (expected 0x13xx)", suite.Name, suite.ID)
			}
		}
	})

	t.Run("Verify descriptions are not empty", func(t *testing.T) {
		for _, suite := range TLS13CipherSuites {
			if suite.Name == "" {
				t.Errorf("Found cipher suite with empty name at ID 0x%04x", suite.ID)
			}
		}
	})
}

func BenchmarkIsTLSv3Compliant(b *testing.B) {
	for i := 0; i < b.N; i++ {
		IsTLSv3Compliant("TLS_AES_128_GCM_SHA256")
	}
}

func BenchmarkIsTLSv3CompliantByValue(b *testing.B) {
	value := [2]byte{0x13, 0x01}
	for i := 0; i < b.N; i++ {
		IsTLSv3CompliantByValue(value)
	}
}
