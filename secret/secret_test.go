package secret

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"github.com/Glonee/tcp-proxy/model"
	"github.com/stretchr/testify/require"
)

var privateKey ed25519.PrivateKey

func TestMain(m *testing.M) {
	oldPub := publicKey
	publicKey, privateKey, _ = ed25519.GenerateKey(rand.Reader)
	m.Run()
	publicKey = oldPub
}

func TestSecret(t *testing.T) {
	require := require.New(t)
	// test leagal sig
	sig, err := GenerateSig(privateKey, &model.MessageBlock{
		UserName:  "test",
		ExpiredAt: time.Now().Add(time.Hour).Unix(),
	})
	require.NoError(err)
	username, ok := VerifyRaw(sig)
	require.True(ok)
	require.Equal("test", username)

	// test expired sig
	sig, err = GenerateSig(privateKey, &model.MessageBlock{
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
	sig, err = GenerateSig(otherSecretKey, &model.MessageBlock{
		UserName:  "test",
		ExpiredAt: time.Now().Add(time.Hour).Unix(),
	})
	require.NoError(err)
	username, ok = VerifyRaw(sig)
	require.False(ok)
	require.Empty(username)
}
