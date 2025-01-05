package secret

import (
	"crypto/ed25519"
	_ "embed"
	"encoding/base64"
)

//go:embed priv.key
var privKey []byte

func Verify(message, sig []byte) bool {
	priv := ed25519.PrivateKey(privKey)
	pub := priv.Public().(ed25519.PublicKey)
	return ed25519.Verify(pub, message, sig)
}

func VerifyBase64(message, sig string) (bool, error) {
	msg, err := base64.RawStdEncoding.DecodeString(message)
	if err != nil {
		return false, err
	}
	signature, err := base64.RawStdEncoding.DecodeString(sig)
	if err != nil {
		return false, err
	}
	return Verify(msg, signature), nil
}
