package main

import (
	"log"
	"os"
	"strconv"
	"time"

	"github.com/Glonee/tcp-proxy/model"
	"github.com/Glonee/tcp-proxy/secret/signer"
)

func main() {
	if len(os.Args) != 3 {
		log.Fatalf("Usage: %s <username> <valid days>", os.Args[0])
	}
	username := os.Args[1]
	validDays := os.Args[2]
	days, err := strconv.Atoi(validDays)
	if err != nil {
		log.Fatalf("Failed to parse valid days: %v", err)
	}
	if days <= 0 {
		log.Fatalf("Valid days should be greater than 0")
	}
	expiredAt := time.Now().Add(time.Duration(days) * 24 * time.Hour).Unix()
	msg := &model.MessageBlock{
		UserName:  username,
		ExpiredAt: expiredAt,
	}
	sigStr, err := signer.GenerateSig(msg)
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
