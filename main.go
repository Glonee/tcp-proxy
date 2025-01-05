package main

import (
	"crypto/tls"
	"log"
	"net/http"
	"os"

	"github.com/Glonee/tcp-proxy/handler"
	"github.com/Glonee/tcp-proxy/utils"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/webtransport-go"
	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
)

func main() {
	if len(os.Args) != 2 {
		log.Fatalf("Usage: %s <domain>", os.Args[0])
	}
	domain := os.Args[1]
	manager := autocert.Manager{
		Prompt:     autocert.AcceptTOS,
		HostPolicy: autocert.HostWhitelist(domain),
		Cache:      autocert.DirCache(utils.CacheDir("golang-autocert")),
	}
	s := webtransport.Server{
		H3: http3.Server{
			Addr: ":443",
			TLSConfig: &tls.Config{
				GetCertificate: manager.GetCertificate,
				NextProtos: []string{
					http3.NextProtoH3, "h2", "http/1.1",
					acme.ALPNProto, // enable tls-alpn ACME challenges
				},
			},
		},
	}
	http.Handle("/", &handler.ConnHandler{WebTransportServer: &s})
	go http.Serve(manager.Listener(), nil)
	err := s.ListenAndServe()
	if err != nil {
		log.Printf("ListenAndServe: %v", err)
	}
}
