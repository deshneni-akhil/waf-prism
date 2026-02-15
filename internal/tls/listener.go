package tls

import (
	"net"
	"sync"

	"github.com/rs/zerolog/log"
)

// FingerprintStore stores JA4 fingerprints keyed by remote address.
var FingerprintStore sync.Map

type FingerprintListener struct {
	inner net.Listener
}

func NewFingerprintListener(ln net.Listener) *FingerprintListener {
	return &FingerprintListener{inner: ln}
}

func (l *FingerprintListener) Accept() (net.Conn, error) {
	conn, err := l.inner.Accept()
	if err != nil {
		return nil, err
	}

	// Wrap connection to intercept ClientHello
	rc := NewReplayConn(conn)

	// Read enough bytes for ClientHello (up to 5KB)
	buf := make([]byte, 5120)
	n, err := conn.Read(buf)
	if err != nil {
		// Can't read, just pass through
		rc.Buffer(buf[:0])
		return rc, nil
	}
	rc.Buffer(buf[:n])

	// Try to parse ClientHello and compute JA4
	fields, err := ParseClientHello(buf[:n])
	if err != nil {
		log.Debug().Err(err).Str("remote", conn.RemoteAddr().String()).Msg("not a TLS ClientHello")
		return rc, nil
	}

	ja4 := ComputeJA4(fields)
	FingerprintStore.Store(conn.RemoteAddr().String(), ja4)
	log.Debug().Str("remote", conn.RemoteAddr().String()).Str("ja4", ja4).Msg("computed JA4 fingerprint")

	return rc, nil
}

func (l *FingerprintListener) Close() error {
	return l.inner.Close()
}

func (l *FingerprintListener) Addr() net.Addr {
	return l.inner.Addr()
}

// GetJA4 retrieves the JA4 fingerprint for a remote address.
func GetJA4(remoteAddr string) string {
	if v, ok := FingerprintStore.Load(remoteAddr); ok {
		return v.(string)
	}
	return ""
}

// ReplayConn wraps a net.Conn and replays buffered bytes before reading from the connection.
type ReplayConn struct {
	net.Conn
	buf    []byte
	offset int
}

func NewReplayConn(conn net.Conn) *ReplayConn {
	return &ReplayConn{Conn: conn}
}

func (c *ReplayConn) Buffer(data []byte) {
	c.buf = make([]byte, len(data))
	copy(c.buf, data)
	c.offset = 0
}

func (c *ReplayConn) Read(p []byte) (int, error) {
	if c.offset < len(c.buf) {
		n := copy(p, c.buf[c.offset:])
		c.offset += n
		return n, nil
	}
	return c.Conn.Read(p)
}
