package secret

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"github.com/Glonee/tcp-proxy/model"
	"github.com/stretchr/testify/require"
)

func TestMain(m *testing.M) {
	oldPub := publicKey
	var err error
	publicKey, privateKey, err = ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	m.Run()
	publicKey = oldPub
}

func TestSecret(t *testing.T) {
	require := require.New(t)
	// test leagal sig
	sig, err := GenerateSig(&model.MessageBlock{
		UserName:  "test",
		ExpiredAt: time.Now().Add(time.Hour).Unix(),
	})
	require.NoError(err)
	username, ok := VerifyRaw(sig)
	require.True(ok)
	require.Equal("test", username)

	// test expired sig
	sig, err = GenerateSig(&model.MessageBlock{
		UserName:  "test",
		ExpiredAt: time.Now().Add(-time.Hour).Unix(),
	})
	require.NoError(err)
	username, ok = VerifyRaw(sig)
	require.False(ok)
	require.Empty(username)

	// test illegal sig
	_, otherSecretKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(err)
	privateKey = otherSecretKey
	sig, err = GenerateSig(&model.MessageBlock{
		UserName:  "test",
		ExpiredAt: time.Now().Add(time.Hour).Unix(),
	})
	require.NoError(err)
	username, ok = VerifyRaw(sig)
	require.False(ok)
	require.Empty(username)
}
