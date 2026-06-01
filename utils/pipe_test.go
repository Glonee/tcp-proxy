package utils

import (
	"io"
	"testing"

	"github.com/stretchr/testify/assert"
)

type pipeSide struct {
	io.Reader
	io.WriteCloser
}

func (p pipeSide) CloseWrite() error {
	return p.Close()
}

func TestPipe(t *testing.T) {
	r1, w1 := io.Pipe()
	r2, w2 := io.Pipe()

	go func() {
		_, _ = w1.Write([]byte("hello"))
		_ = w1.Close()
	}()

	go func() {
		err := Pipe(pipeSide{r1, w1}, pipeSide{r2, w2})
		assert.NoError(t, err)
	}()

	buf := make([]byte, 5)
	_, _ = r2.Read(buf)
	assert.Equal(t, "hello", string(buf))
}
