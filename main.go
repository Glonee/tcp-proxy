package main

import (
	"crypto/tls"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"runtime"

	"github.com/Glonee/tcp-proxy/handler"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/webtransport-go"
	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
)

func homeDir() string {
	if runtime.GOOS == "windows" {
		return os.Getenv("HOMEDRIVE") + os.Getenv("HOMEPATH")
	}
	if h := os.Getenv("HOME"); h != "" {
		return h
	}
	return "/"
}

func cacheDir() string {
	const base = "golang-autocert"
	switch runtime.GOOS {
	case "darwin":
		return filepath.Join(homeDir(), "Library", "Caches", base)
	case "windows":
		for _, ev := range []string{"APPDATA", "CSIDL_APPDATA", "TEMP", "TMP"} {
			if v := os.Getenv(ev); v != "" {
				return filepath.Join(v, base)
			}
		}
		// Worst case:
		return filepath.Join(homeDir(), base)
	}
	if xdg := os.Getenv("XDG_CACHE_HOME"); xdg != "" {
		return filepath.Join(xdg, base)
	}
	return filepath.Join(homeDir(), ".cache", base)
}

func main() {
	manager := autocert.Manager{
		Prompt:     autocert.AcceptTOS,
		HostPolicy: autocert.HostWhitelist("mc.glonee.dev"),
		Cache:      autocert.DirCache(cacheDir()),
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
	err := s.ListenAndServe()
	if err != nil {
		log.Printf("ListenAndServe: %v", err)
	}
}
