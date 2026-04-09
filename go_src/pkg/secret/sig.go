package secret

import (
	"crypto/ed25519"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"strings"
	"sync"

	"github.com/Glonee/tcp-proxy/pkg/model"
)

//go:embed priv.pem
var privPEM []byte
var (
	privateKey ed25519.PrivateKey
	sigMu      sync.RWMutex
)

func init() {
	if err := SetPrivateKey(privPEM); err != nil {
		panic(err)
	}
}

func SetPrivateKey(pemBytes []byte) error {
	sigMu.Lock()
	defer sigMu.Unlock()
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return fmt.Errorf("failed to decode PEM block")
	}
	priv, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return err
	}
	var ok bool
	privateKey, ok = priv.(ed25519.PrivateKey)
	if !ok {
		return fmt.Errorf("not an ed25519 private key")
	}
	return nil
}

func GenerateSig(msg *model.MessageBlock) (string, error) {
	sigMu.RLock()
	defer sigMu.RUnlock()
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
	str.WriteString(".") //nolint:errcheck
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
