package secret

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strings"

	"github.com/Glonee/tcp-proxy/model"
)

func GenerateSig(priv ed25519.PrivateKey, msg *model.MessageBlock) (string, error) {
	msgBytes, err := json.Marshal(msg)
	if err != nil {
		return "", err
	}
	signature := ed25519.Sign(priv, msgBytes)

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
