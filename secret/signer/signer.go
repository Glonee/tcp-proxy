package signer

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/Glonee/tcp-proxy/model"
)

func GenerateSig(msg *model.MessageBlock) (string, error) {
	key, err := LoadPrivateKey(DefaultPrivateKeyPath())
	if err != nil {
		return "", err
	}
	return GenerateSigWithKey(msg, key)
}

func GenerateSigWithKey(msg *model.MessageBlock, privateKey ed25519.PrivateKey) (string, error) {
	msgBytes, err := json.Marshal(msg)
	if err != nil {
		return "", err
	}
	signature := ed25519.Sign(privateKey, msgBytes)

	var str strings.Builder
	enc := base64.NewEncoder(base64.RawStdEncoding, &str)
	if _, err = enc.Write(msgBytes); err != nil {
		return "", err
	}
	if err = enc.Close(); err != nil {
		return "", err
	}
	str.WriteString(".") //nolint:errcheck
	enc = base64.NewEncoder(base64.RawStdEncoding, &str)
	if _, err = enc.Write(signature); err != nil {
		return "", err
	}
	if err = enc.Close(); err != nil {
		return "", err
	}
	return str.String(), nil
}

func LoadPrivateKey(path string) (ed25519.PrivateKey, error) {
	privPEM, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	priv, _ := pem.Decode(privPEM)
	if priv == nil {
		return nil, fmt.Errorf("failed to decode private key PEM")
	}
	privKey, err := x509.ParsePKCS8PrivateKey(priv.Bytes)
	if err != nil {
		return nil, err
	}
	key, ok := privKey.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("private key is %T, not ed25519.PrivateKey", privKey)
	}
	return key, nil
}

func DefaultPrivateKeyPath() string {
	_, filename, _, ok := runtime.Caller(0)
	if !ok {
		return filepath.Join("secret", "priv.pem")
	}
	return filepath.Join(filepath.Dir(filename), "..", "priv.pem")
}
