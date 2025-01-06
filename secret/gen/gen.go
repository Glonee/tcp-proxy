package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
)

func main() {
	GenerateKey()
}

func GenerateKey() {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	pubDer, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		panic(err)
	}
	privDer, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		panic(err)
	}
	if err := EncodePem("pub.pem", pubDer, "PUBLIC KEY"); err != nil {
		panic(err)
	}
	if err := EncodePem("priv.pem", privDer, "PRIVATE KEY"); err != nil {
		panic(err)
	}
}

func EncodePem(filename string, der []byte, pemType string) error {
	file, err := os.Create(filename)
	if err != nil {
		return err
	}
	defer file.Close()
	return pem.Encode(file, &pem.Block{Type: pemType, Bytes: der})
}
