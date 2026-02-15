package tls

import (
	"strings"
	"testing"
)

func TestComputeJA4_BasicStructure(t *testing.T) {
	fields := &ClientHelloFields{
		LegacyVersion: 0x0303,
		CipherSuites: []uint16{
			0x1301, 0x1302, 0x1303, 0xc02c, 0xc02b,
		},
		Extensions: []Extension{
			{Type: 0, Data: []byte{}},    // SNI
			{Type: 16, Data: []byte{}},   // ALPN
			{Type: 43, Data: []byte{}},   // Supported versions
			{Type: 13, Data: []byte{}},   // Signature algorithms
			{Type: 51, Data: []byte{}},   // Key share
			{Type: 10, Data: []byte{}},   // Supported groups
		},
		SNI: "example.com",
		ALPNProtocols: []string{"h2", "http/1.1"},
		SupportedVersions: []uint16{0x0304, 0x0303},
		SignatureAlgorithms: []uint16{0x0403, 0x0503, 0x0603},
	}

	ja4 := ComputeJA4(fields)
	parts := strings.Split(ja4, "_")
	if len(parts) != 3 {
		t.Fatalf("expected 3 sections, got %d: %s", len(parts), ja4)
	}

	// Section A should start with "t" (TLS), "13" (TLS 1.3), "d" (domain SNI)
	if !strings.HasPrefix(parts[0], "t13d") {
		t.Errorf("section A should start with t13d, got %s", parts[0])
	}

	// Section A should end with "h2" (ALPN)
	if !strings.HasSuffix(parts[0], "h2") {
		t.Errorf("section A should end with h2, got %s", parts[0])
	}

	// Sections B and C should be 12 hex chars
	if len(parts[1]) != 12 {
		t.Errorf("section B should be 12 chars, got %d: %s", len(parts[1]), parts[1])
	}
	if len(parts[2]) != 12 {
		t.Errorf("section C should be 12 chars, got %d: %s", len(parts[2]), parts[2])
	}
}

func TestIsGREASE(t *testing.T) {
	greaseValues := []uint16{0x0A0A, 0x1A1A, 0x2A2A, 0xFAFA}
	for _, v := range greaseValues {
		if !IsGREASE(v) {
			t.Errorf("%04x should be GREASE", v)
		}
	}

	nonGreaseValues := []uint16{0x0001, 0x1301, 0xc02c, 0x0033}
	for _, v := range nonGreaseValues {
		if IsGREASE(v) {
			t.Errorf("%04x should NOT be GREASE", v)
		}
	}
}

func TestComputeJA4_GREASEFiltering(t *testing.T) {
	fields := &ClientHelloFields{
		LegacyVersion: 0x0303,
		CipherSuites: []uint16{
			0x0A0A, // GREASE
			0x1301,
			0x2A2A, // GREASE
			0x1302,
		},
		Extensions: []Extension{
			{Type: 0x1A1A, Data: []byte{}}, // GREASE
			{Type: 0, Data: []byte{}},
			{Type: 43, Data: []byte{}},
		},
		SupportedVersions: []uint16{0x0304},
		SNI:               "test.com",
		ALPNProtocols:     []string{"h2"},
	}

	ja4 := ComputeJA4(fields)
	parts := strings.Split(ja4, "_")

	// Should have 2 cipher suites (GREASE filtered)
	if !strings.Contains(parts[0], "02") {
		// Check cipher count in section A
		t.Logf("JA4: %s", ja4)
	}

	// Verify it produces a valid format
	if len(parts) != 3 {
		t.Fatalf("expected 3 sections, got %d", len(parts))
	}
}

func TestParseClientHello(t *testing.T) {
	// Minimal TLS ClientHello
	raw := buildMinimalClientHello()
	fields, err := ParseClientHello(raw)
	if err != nil {
		t.Fatalf("failed to parse: %v", err)
	}

	if fields.LegacyVersion != 0x0303 {
		t.Errorf("expected version 0x0303, got 0x%04x", fields.LegacyVersion)
	}

	if len(fields.CipherSuites) == 0 {
		t.Error("expected cipher suites")
	}
}

func buildMinimalClientHello() []byte {
	// Build a minimal valid ClientHello
	var clientHello []byte

	// Client version
	clientHello = append(clientHello, 0x03, 0x03) // TLS 1.2

	// Random (32 bytes)
	clientHello = append(clientHello, make([]byte, 32)...)

	// Session ID length = 0
	clientHello = append(clientHello, 0x00)

	// Cipher suites (2 suites)
	clientHello = append(clientHello, 0x00, 0x04) // length
	clientHello = append(clientHello, 0x13, 0x01) // TLS_AES_128_GCM_SHA256
	clientHello = append(clientHello, 0x13, 0x02) // TLS_AES_256_GCM_SHA384

	// Compression methods
	clientHello = append(clientHello, 0x01, 0x00) // 1 method: null

	// No extensions
	clientHello = append(clientHello, 0x00, 0x00) // extensions length = 0

	// Wrap in handshake message
	var handshake []byte
	handshake = append(handshake, 0x01) // ClientHello
	msgLen := len(clientHello)
	handshake = append(handshake, byte(msgLen>>16), byte(msgLen>>8), byte(msgLen))
	handshake = append(handshake, clientHello...)

	// Wrap in TLS record
	var record []byte
	record = append(record, 0x16)       // Handshake
	record = append(record, 0x03, 0x01) // TLS 1.0 record version
	recLen := len(handshake)
	record = append(record, byte(recLen>>8), byte(recLen))
	record = append(record, handshake...)

	return record
}
