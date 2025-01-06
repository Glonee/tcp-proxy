package main

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"log"
	"os"
	"strconv"
	"time"

	"github.com/Glonee/tcp-proxy/model"
)

func main() {
	if len(os.Args) != 4 {
		log.Fatalf("Usage: %s <priv.pem> <username> <valid days>", os.Args[0])
	}
	privPEM := os.Args[1]
	username := os.Args[2]
	validDays := os.Args[3]
	days, err := strconv.Atoi(validDays)
	if err != nil {
		log.Fatalf("Failed to parse valid days: %v", err)
	}
	if days <= 0 {
		log.Fatalf("Valid days should be greater than 0")
	}
	edxpiredAt := time.Now().Add(time.Duration(days) * 24 * time.Hour).Unix()
	privKey, err := readPemFile(privPEM)
	if err != nil {
		log.Fatalf("Failed to read private key: %v", err)
	}
	msg := &model.MessageBlock{
		UserName:  username,
		ExpiredAt: edxpiredAt,
	}
	msgBytes, err := json.Marshal(msg)
	if err != nil {
		log.Fatalf("Failed to marshal message: %v", err)
	}
	signature := ed25519.Sign(privKey, msgBytes)

	file, err := os.Create(username + ".sig")
	if err != nil {
		log.Fatalf("Failed to create signature file: %v", err)
	}
	defer file.Close()

	_, err = base64.NewEncoder(base64.RawStdEncoding, file).Write(msgBytes)
	if err != nil {
		log.Fatalf("Failed to encode message: %v", err)
	}
	_, err = file.WriteString(".")
	if err != nil {
		log.Fatalf("Failed to write separator: %v", err)
	}
	_, err = base64.NewEncoder(base64.RawStdEncoding, file).Write(signature)
	if err != nil {
		log.Fatalf("Failed to encode signature: %v", err)
	}
}

func readPemFile(filename string) (ed25519.PrivateKey, error) {
	pemData, err := os.ReadFile(filename)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(pemData)
	if block == nil {
		return nil, errors.New("failed to decode PEM block")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	ed25519Key, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("not an ed25519 private key")
	}
	return ed25519Key, nil
}
