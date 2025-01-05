package main

import (
	"net/http"

	"github.com/Glonee/tcp-proxy/handler"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/webtransport-go"
)

func main() {
	s := webtransport.Server{
		H3: http3.Server{
			Addr: ":443",
		},
	}
	http.Handle("/", &handler.ConnHandler{WebTransportServer: &s})
}
