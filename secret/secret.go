package secret

import (
	"crypto/ed25519"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"strings"
	"time"

	"github.com/Glonee/tcp-proxy/model"
)

//go:generate go run github.com/Glonee/tcp-proxy/secret/gen
//go:embed pub.pem
var pubPEM []byte
var publicKey ed25519.PublicKey

func init() {
	pubKey, _ := pem.Decode(pubPEM)
	pub, err := x509.ParsePKIXPublicKey(pubKey.Bytes)
	if err != nil {
		panic(err)
	}
	publicKey = pub.(ed25519.PublicKey)
}

func Verify(message, sig []byte) bool {
	return ed25519.Verify(publicKey, message, sig)
}

func VerifyBase64(message, sig string) ([]byte, bool, error) {
	msg, err := base64.RawStdEncoding.DecodeString(message)
	if err != nil {
		return nil, false, err
	}
	signature, err := base64.RawStdEncoding.DecodeString(sig)
	if err != nil {
		return nil, false, err
	}
	return msg, Verify(msg, signature), nil
}

func VerifyRaw(rawMsg string) (string, bool) {
	msgs := strings.Split(rawMsg, ".")
	if len(msgs) != 2 {
		return "", false
	}
	if len(msgs[0]) == 0 || len(msgs[1]) == 0 {
		return "", false
	}

	msg, ok, err := VerifyBase64(msgs[0], msgs[1])
	if !ok || err != nil {
		return "", false
	}

	var msgBlock model.MessageBlock
	err = json.Unmarshal(msg, &msgBlock)
	if err != nil {
		return "", false
	}

	if time.Now().Unix() >= msgBlock.ExpiredAt {
		return "", false
	}
	return msgBlock.UserName, true
}
