package sniffer

// CipherSuite represents a TLS cipher suite, conforming to crypto/tls.CipherSuite
type CipherSuite struct {
	ID                uint16   // the cipher suite ID
	Name              string   // the name of the cipher suite
	SupportedVersions []uint16 // list of TLS protocol versions that support this cipher suite
	Insecure          bool     // whether the cipher suite is considered insecure
}

// TLS 1.3 Cipher Suites as defined in RFC 8446
var TLS13CipherSuites = []CipherSuite{
	{
		Name:              "TLS_AES_128_GCM_SHA256",
		ID:                0x1301,
		SupportedVersions: []uint16{0x0304}, // TLS 1.3
		Insecure:          false,
	},
	{
		Name:              "TLS_AES_256_GCM_SHA384",
		ID:                0x1302,
		SupportedVersions: []uint16{0x0304}, // TLS 1.3
		Insecure:          false,
	},
	{
		Name:              "TLS_CHACHA20_POLY1305_SHA256",
		ID:                0x1303,
		SupportedVersions: []uint16{0x0304}, // TLS 1.3
		Insecure:          false,
	},
	{
		Name:              "TLS_AES_128_CCM_SHA256",
		ID:                0x1304,
		SupportedVersions: []uint16{0x0304}, // TLS 1.3
		Insecure:          false,
	},
	{
		Name:              "TLS_AES_128_CCM_8_SHA256",
		ID:                0x1305,
		SupportedVersions: []uint16{0x0304}, // TLS 1.3
		Insecure:          false,
	},
}

// IsTLSv3Compliant checks if the given cipher suite name is a valid TLS 1.3 cipher suite
func IsTLSv3Compliant(cipherSuite string) bool {
	for _, suite := range TLS13CipherSuites {
		if suite.Name == cipherSuite {
			return true
		}
	}
	return false
}

// IsTLSv3CompliantByValue checks if the given byte value is a valid TLS 1.3 cipher suite
func IsTLSv3CompliantByValue(value [2]byte) bool {
	id := uint16(value[0])<<8 | uint16(value[1])
	for _, suite := range TLS13CipherSuites {
		if suite.ID == id {
			return true
		}
	}
	return false
}
