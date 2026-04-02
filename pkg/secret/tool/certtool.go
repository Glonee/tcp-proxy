package main

import (
	"log"
	"os"
	"strconv"
	"time"

	"github.com/Glonee/tcp-proxy/pkg/model"
	"github.com/Glonee/tcp-proxy/pkg/secret"
)

func main() {
	if len(os.Args) < 3 || len(os.Args) > 4 {
		log.Fatalf("Usage: %s <username> <valid days> [priv.pem]", os.Args[0])
	}
	username := os.Args[1]
	validDays := os.Args[2]
	
	if len(os.Args) == 4 {
		privPath := os.Args[3]
		pemBytes, err := os.ReadFile(privPath)
		if err != nil {
			log.Fatalf("Failed to read private key: %v", err)
		}
		if err := secret.SetPrivateKey(pemBytes); err != nil {
			log.Fatalf("Failed to set private key: %v", err)
		}
	}
	days, err := strconv.Atoi(validDays)
	if err != nil {
		log.Fatalf("Failed to parse valid days: %v", err)
	}
	if days <= 0 {
		log.Fatalf("Valid days should be greater than 0")
	}
	edxpiredAt := time.Now().Add(time.Duration(days) * 24 * time.Hour).Unix()
	if err != nil {
		log.Fatalf("Failed to read private key: %v", err)
	}
	msg := &model.MessageBlock{
		UserName:  username,
		ExpiredAt: edxpiredAt,
	}
	sigStr, err := secret.GenerateSig(msg)
	if err != nil {
		log.Fatalf("Failed to create signature file: %v", err)
	}
	file, err := os.Create(username + ".sig")
	if err != nil {
		log.Fatalf("Failed to create signature file: %v", err)
	}
	defer file.Close()
	_, err = file.WriteString(sigStr)
	if err != nil {
		log.Fatalf("Failed to create signature file: %v", err)
	}
}
