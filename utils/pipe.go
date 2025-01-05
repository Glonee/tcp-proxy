package utils

import (
	"io"

	"golang.org/x/sync/errgroup"
)

func Pipe(a, b io.ReadWriteCloser) error {
	defer a.Close()
	defer b.Close()
	var eg errgroup.Group
	eg.Go(func() error {
		_, err := io.Copy(a, b)
		return err
	})
	eg.Go(func() error {
		_, err := io.Copy(b, a)
		return err
	})
	return eg.Wait()
}
