package utils

import (
	"errors"
	"io"
	"net"

	"golang.org/x/sync/errgroup"
)

type closeWriter interface {
	CloseWrite() error
}

func Pipe(a, b io.ReadWriteCloser) error {
	var eg errgroup.Group
	eg.Go(func() error {
		return copyAndCloseWrite(a, b)
	})
	eg.Go(func() error {
		return copyAndCloseWrite(b, a)
	})
	return eg.Wait()
}

func copyAndCloseWrite(dst, src io.ReadWriteCloser) error {
	_, copyErr := io.Copy(dst, src)
	closeErr := closeWrite(dst)
	if copyErr != nil && !isClosedErr(copyErr) {
		return copyErr
	}
	if closeErr != nil && !isClosedErr(closeErr) {
		return closeErr
	}
	return nil
}

func closeWrite(conn io.Closer) error {
	if c, ok := conn.(closeWriter); ok {
		return c.CloseWrite()
	}
	return nil
}

func isClosedErr(err error) bool {
	return errors.Is(err, io.ErrClosedPipe) || errors.Is(err, net.ErrClosed)
}
