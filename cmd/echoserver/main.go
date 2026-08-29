package main

import (
	"encoding/json"
	"flag"
	"io"
	"log"
	"net/http"
)

type echoResponse struct {
	Method     string              `json:"method"`
	Path       string              `json:"path"`
	Headers    map[string][]string `json:"headers"`
	BodyLength int                 `json:"body_length"`
}

func echoHandler(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	resp := echoResponse{
		Method:     r.Method,
		Path:       r.URL.Path,
		Headers:    map[string][]string(r.Header),
		BodyLength: len(body),
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}

func main() {
	httpAddr := flag.String("http-addr", ":8080", "HTTP listen address")
	httpsAddr := flag.String("https-addr", ":8443", "HTTPS listen address")
	tlsCert := flag.String("tls-cert", "", "path to TLS certificate for the HTTPS listener")
	tlsKey := flag.String("tls-key", "", "path to TLS key for the HTTPS listener")
	flag.Parse()

	mux := http.NewServeMux()
	mux.HandleFunc("/", echoHandler)

	errCh := make(chan error, 2)
	go func() {
		log.Printf("echoserver: HTTP listening on %s", *httpAddr)
		errCh <- http.ListenAndServe(*httpAddr, mux)
	}()

	if *tlsCert != "" && *tlsKey != "" {
		go func() {
			log.Printf("echoserver: HTTPS listening on %s", *httpsAddr)
			errCh <- http.ListenAndServeTLS(*httpsAddr, *tlsCert, *tlsKey, mux)
		}()
	}

	log.Fatal(<-errCh)
}
