package smart

import (
	"errors"
	"io"
	"net"
	"sync/atomic"

	"github.com/metacubex/mihomo/common/buf"
	N "github.com/metacubex/mihomo/common/net"
	C "github.com/metacubex/mihomo/constant"
)

type firstReadCallbackConn struct {
	C.Conn
	onFirstRead func(err error)
	done        atomic.Bool
	localClosed atomic.Bool
}

// NewFirstReadCallbackConn wraps c to observe the first read result once, then marks itself
// replaceable so sing's copy engine unwraps back to the underlying conn (preserving Linux splice).
func NewFirstReadCallbackConn(c C.Conn, onFirstRead func(err error)) C.Conn {
	return &firstReadCallbackConn{
		Conn:        c,
		onFirstRead: onFirstRead,
	}
}

func (c *firstReadCallbackConn) notify(readBytes int, err error) {
	if !c.done.CompareAndSwap(false, true) || c.onFirstRead == nil {
		return
	}
	if readBytes == 0 && err != nil {
		if c.localClosed.Load() || errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
			return
		}
		c.onFirstRead(err)
		return
	}
	c.onFirstRead(nil)
}

func (c *firstReadCallbackConn) Close() error {
	c.localClosed.Store(true)
	return c.Conn.Close()
}

func (c *firstReadCallbackConn) CloseWrite() error {
	c.localClosed.Store(true)
	if wc, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return wc.CloseWrite()
	}
	return c.Conn.Close()
}

func (c *firstReadCallbackConn) Read(b []byte) (int, error) {
	if c.done.Load() {
		return c.Conn.Read(b)
	}
	n, err := c.Conn.Read(b)
	c.notify(n, err)
	return n, err
}

func (c *firstReadCallbackConn) ReadBuffer(buffer *buf.Buffer) error {
	if c.done.Load() {
		return c.Conn.ReadBuffer(buffer)
	}
	before := buffer.Len()
	err := c.Conn.ReadBuffer(buffer)
	c.notify(buffer.Len()-before, err)
	return err
}

func (c *firstReadCallbackConn) Upstream() any {
	return c.Conn
}

func (c *firstReadCallbackConn) WriterReplaceable() bool {
	return true
}

func (c *firstReadCallbackConn) WriterPossiblyReplaceable() bool {
	return false
}

func (c *firstReadCallbackConn) ReaderReplaceable() bool {
	return c.done.Load()
}

func (c *firstReadCallbackConn) ReaderPossiblyReplaceable() bool {
	return !c.done.Load()
}

var _ N.ExtendedConn = (*firstReadCallbackConn)(nil)
