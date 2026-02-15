package tls

import (
	"crypto/sha256"
	"fmt"
	"sort"
	"strings"
)

func ComputeJA4(fields *ClientHelloFields) string {
	sectionA := computeSectionA(fields)
	sectionB := computeSectionB(fields)
	sectionC := computeSectionC(fields)
	return sectionA + "_" + sectionB + "_" + sectionC
}

func computeSectionA(fields *ClientHelloFields) string {
	// Protocol: always "t" for TLS
	proto := "t"

	// Version: highest supported version
	version := resolveVersion(fields)

	// SNI: "d" if domain present, "i" if IP or empty
	sni := "i"
	if fields.SNI != "" && !isIP(fields.SNI) {
		sni = "d"
	}

	// Cipher suite count (non-GREASE)
	cipherCount := 0
	for _, cs := range fields.CipherSuites {
		if !IsGREASE(cs) {
			cipherCount++
		}
	}

	// Extension count (non-GREASE)
	extCount := 0
	for _, ext := range fields.Extensions {
		if !IsGREASE(ext.Type) {
			extCount++
		}
	}

	// First ALPN protocol
	alpn := "00"
	if len(fields.ALPNProtocols) > 0 {
		first := fields.ALPNProtocols[0]
		if len(first) >= 2 {
			alpn = first[:2]
		}
	}

	return fmt.Sprintf("%s%s%s%02d%02d%s", proto, version, sni, cipherCount, extCount, alpn)
}

func computeSectionB(fields *ClientHelloFields) string {
	var ciphers []string
	for _, cs := range fields.CipherSuites {
		if !IsGREASE(cs) {
			ciphers = append(ciphers, fmt.Sprintf("%04x", cs))
		}
	}
	sort.Strings(ciphers)
	joined := strings.Join(ciphers, ",")
	return truncatedSHA256(joined)
}

func computeSectionC(fields *ClientHelloFields) string {
	var parts []string

	// Non-GREASE extension types sorted
	var extTypes []string
	for _, ext := range fields.Extensions {
		if !IsGREASE(ext.Type) {
			// Skip SNI (0) and ALPN (16) as they're in section A
			if ext.Type != 0 && ext.Type != 16 {
				extTypes = append(extTypes, fmt.Sprintf("%04x", ext.Type))
			}
		}
	}
	sort.Strings(extTypes)
	parts = append(parts, strings.Join(extTypes, ","))

	// Signature algorithms sorted
	var sigAlgs []string
	for _, sa := range fields.SignatureAlgorithms {
		if !IsGREASE(sa) {
			sigAlgs = append(sigAlgs, fmt.Sprintf("%04x", sa))
		}
	}
	sort.Strings(sigAlgs)
	if len(sigAlgs) > 0 {
		parts = append(parts, strings.Join(sigAlgs, ","))
	}

	joined := strings.Join(parts, "_")
	return truncatedSHA256(joined)
}

func truncatedSHA256(input string) string {
	h := sha256.Sum256([]byte(input))
	return fmt.Sprintf("%x", h[:6]) // 12 hex chars
}

func resolveVersion(fields *ClientHelloFields) string {
	// Check supported_versions extension first
	highest := fields.LegacyVersion
	for _, v := range fields.SupportedVersions {
		if !IsGREASE(v) && v > highest {
			highest = v
		}
	}

	switch highest {
	case 0x0304:
		return "13"
	case 0x0303:
		return "12"
	case 0x0302:
		return "11"
	case 0x0301:
		return "10"
	default:
		return "00"
	}
}

func isIP(s string) bool {
	for _, c := range s {
		if c != '.' && c != ':' && (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}
