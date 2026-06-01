package secret

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"testing"
	"time"

	"github.com/Glonee/tcp-proxy/model"
	"github.com/Glonee/tcp-proxy/secret/signer"
	"github.com/stretchr/testify/require"
)

var testPrivateKey ed25519.PrivateKey

func TestMain(m *testing.M) {
	oldPub := publicKey
	var err error
	publicKey, testPrivateKey, err = ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	m.Run()
	publicKey = oldPub
}

func TestSecret(t *testing.T) {
	require := require.New(t)
	// test leagal sig
	sig, err := signer.GenerateSigWithKey(&model.MessageBlock{
		UserName:  "test",
		ExpiredAt: time.Now().Add(time.Hour).Unix(),
	}, testPrivateKey)
	require.NoError(err)
	username, ok := VerifyRaw(sig)
	require.True(ok)
	require.Equal("test", username)

	// test expired sig
	sig, err = signer.GenerateSigWithKey(&model.MessageBlock{
		UserName:  "test",
		ExpiredAt: time.Now().Add(-time.Hour).Unix(),
	}, testPrivateKey)
	require.NoError(err)
	username, ok = VerifyRaw(sig)
	require.False(ok)
	require.Empty(username)

	// test illegal sig (wrong key)
	_, otherSecretKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(err)
	sig, err = signer.GenerateSigWithKey(&model.MessageBlock{
		UserName:  "test",
		ExpiredAt: time.Now().Add(time.Hour).Unix(),
	}, otherSecretKey)
	require.NoError(err)
	username, ok = VerifyRaw(sig)
	require.False(ok)
	require.Empty(username)

	// test invalid format
	username, ok = VerifyRaw("invalid")
	require.False(ok)
	username, ok = VerifyRaw("a.b.c")
	require.False(ok)
	username, ok = VerifyRaw(".")
	require.False(ok)

	// test invalid base64
	username, ok = VerifyRaw("msg.sig!")
	require.False(ok)

	// test invalid json
	invalidJSON := base64.RawStdEncoding.EncodeToString([]byte("{invalid}"))
	validSig := ed25519.Sign(testPrivateKey, []byte("{invalid}"))
	sigStr := invalidJSON + "." + base64.RawStdEncoding.EncodeToString(validSig)
	username, ok = VerifyRaw(sigStr)
	require.False(ok)
}

func TestVerifyBase64(t *testing.T) {
	require := require.New(t)
	_, _, err := VerifyBase64("invalid!", "sig")
	require.Error(err)
	_, _, err = VerifyBase64("msg", "invalid!")
	require.Error(err)
}
