package tls

import (
	"encoding/binary"
	"errors"
)

type ClientHelloFields struct {
	LegacyVersion    uint16
	CipherSuites     []uint16
	CompressionMethods []byte
	Extensions       []Extension
	SNI              string
	ALPNProtocols    []string
	SupportedVersions []uint16
	SignatureAlgorithms []uint16
}

type Extension struct {
	Type uint16
	Data []byte
}

var (
	ErrNotTLSHandshake = errors.New("not a TLS handshake record")
	ErrNotClientHello  = errors.New("not a ClientHello message")
	ErrTruncated       = errors.New("truncated data")
)

func ParseClientHello(raw []byte) (*ClientHelloFields, error) {
	if len(raw) < 5 {
		return nil, ErrTruncated
	}

	// TLS record layer
	contentType := raw[0]
	if contentType != 22 { // Handshake
		return nil, ErrNotTLSHandshake
	}

	recordLen := int(binary.BigEndian.Uint16(raw[3:5]))
	if len(raw) < 5+recordLen {
		return nil, ErrTruncated
	}

	handshake := raw[5 : 5+recordLen]
	if len(handshake) < 4 {
		return nil, ErrTruncated
	}

	// Handshake header
	handshakeType := handshake[0]
	if handshakeType != 1 { // ClientHello
		return nil, ErrNotClientHello
	}

	msgLen := int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3])
	if len(handshake) < 4+msgLen {
		return nil, ErrTruncated
	}

	msg := handshake[4 : 4+msgLen]
	fields := &ClientHelloFields{}

	offset := 0

	// Client version
	if offset+2 > len(msg) {
		return nil, ErrTruncated
	}
	fields.LegacyVersion = binary.BigEndian.Uint16(msg[offset:])
	offset += 2

	// Random (32 bytes)
	if offset+32 > len(msg) {
		return nil, ErrTruncated
	}
	offset += 32

	// Session ID
	if offset+1 > len(msg) {
		return nil, ErrTruncated
	}
	sessIDLen := int(msg[offset])
	offset++
	if offset+sessIDLen > len(msg) {
		return nil, ErrTruncated
	}
	offset += sessIDLen

	// Cipher suites
	if offset+2 > len(msg) {
		return nil, ErrTruncated
	}
	cipherLen := int(binary.BigEndian.Uint16(msg[offset:]))
	offset += 2
	if offset+cipherLen > len(msg) {
		return nil, ErrTruncated
	}
	for i := 0; i < cipherLen; i += 2 {
		fields.CipherSuites = append(fields.CipherSuites, binary.BigEndian.Uint16(msg[offset+i:]))
	}
	offset += cipherLen

	// Compression methods
	if offset+1 > len(msg) {
		return nil, ErrTruncated
	}
	compLen := int(msg[offset])
	offset++
	if offset+compLen > len(msg) {
		return nil, ErrTruncated
	}
	fields.CompressionMethods = msg[offset : offset+compLen]
	offset += compLen

	// Extensions
	if offset+2 > len(msg) {
		return fields, nil // No extensions
	}
	extLen := int(binary.BigEndian.Uint16(msg[offset:]))
	offset += 2
	if offset+extLen > len(msg) {
		return nil, ErrTruncated
	}

	extData := msg[offset : offset+extLen]
	extOffset := 0
	for extOffset+4 <= len(extData) {
		extType := binary.BigEndian.Uint16(extData[extOffset:])
		extDataLen := int(binary.BigEndian.Uint16(extData[extOffset+2:]))
		extOffset += 4
		if extOffset+extDataLen > len(extData) {
			break
		}

		ext := Extension{
			Type: extType,
			Data: extData[extOffset : extOffset+extDataLen],
		}
		fields.Extensions = append(fields.Extensions, ext)

		// Parse specific extensions
		switch extType {
		case 0: // SNI
			fields.SNI = parseSNI(ext.Data)
		case 16: // ALPN
			fields.ALPNProtocols = parseALPN(ext.Data)
		case 43: // Supported versions
			fields.SupportedVersions = parseSupportedVersions(ext.Data)
		case 13: // Signature algorithms
			fields.SignatureAlgorithms = parseSignatureAlgorithms(ext.Data)
		}

		extOffset += extDataLen
	}

	return fields, nil
}

func parseSNI(data []byte) string {
	if len(data) < 5 {
		return ""
	}
	// Skip list length (2) and type (1)
	nameLen := int(binary.BigEndian.Uint16(data[3:5]))
	if len(data) < 5+nameLen {
		return ""
	}
	return string(data[5 : 5+nameLen])
}

func parseALPN(data []byte) []string {
	if len(data) < 2 {
		return nil
	}
	listLen := int(binary.BigEndian.Uint16(data[:2]))
	if len(data) < 2+listLen {
		return nil
	}
	var protocols []string
	offset := 2
	for offset < 2+listLen {
		if offset >= len(data) {
			break
		}
		pLen := int(data[offset])
		offset++
		if offset+pLen > len(data) {
			break
		}
		protocols = append(protocols, string(data[offset:offset+pLen]))
		offset += pLen
	}
	return protocols
}

func parseSupportedVersions(data []byte) []uint16 {
	if len(data) < 1 {
		return nil
	}
	listLen := int(data[0])
	if len(data) < 1+listLen {
		return nil
	}
	var versions []uint16
	for i := 1; i < 1+listLen; i += 2 {
		if i+1 < len(data) {
			versions = append(versions, binary.BigEndian.Uint16(data[i:]))
		}
	}
	return versions
}

func parseSignatureAlgorithms(data []byte) []uint16 {
	if len(data) < 2 {
		return nil
	}
	listLen := int(binary.BigEndian.Uint16(data[:2]))
	if len(data) < 2+listLen {
		return nil
	}
	var algos []uint16
	for i := 2; i < 2+listLen; i += 2 {
		if i+1 < len(data) {
			algos = append(algos, binary.BigEndian.Uint16(data[i:]))
		}
	}
	return algos
}

func IsGREASE(val uint16) bool {
	return (val & 0x0F0F) == 0x0A0A
}
