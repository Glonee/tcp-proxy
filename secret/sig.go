package secret

import (
	"crypto/ed25519"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"strings"

	"github.com/Glonee/tcp-proxy/model"
)

//go:embed priv.pem
var privPEM []byte
var privateKey ed25519.PrivateKey

func init() {
	priv, _ := pem.Decode(privPEM)
	privKey, err := x509.ParsePKCS8PrivateKey(priv.Bytes)
	if err != nil {
		panic(err)
	}
	privateKey = privKey.(ed25519.PrivateKey)
}

func GenerateSig(msg *model.MessageBlock) (string, error) {
	msgBytes, err := json.Marshal(msg)
	if err != nil {
		return "", err
	}
	signature := ed25519.Sign(privateKey, msgBytes)

	var str strings.Builder
	enc := base64.NewEncoder(base64.RawStdEncoding, &str)
	_, err = enc.Write(msgBytes)
	if err != nil {
		return "", err
	}
	if err = enc.Close(); err != nil {
		return "", err
	}
	_, err = str.WriteString(".")
	if err != nil {
		return "", err
	}
	enc = base64.NewEncoder(base64.RawStdEncoding, &str)
	_, err = enc.Write(signature)
	if err != nil {
		return "", err
	}
	if err = enc.Close(); err != nil {
		return "", err
	}
	return str.String(), nil
}
