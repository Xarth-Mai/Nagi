// SPDX-License-Identifier: MPL-2.0
package main

import (
	"bytes"
	"encoding/base64"
	"io"
	"log"
	"net/http"
	"os"
	"time"
)

func main() {
	if len(os.Args) != 4 {
		log.Fatal("usage: https-fixture cert key signed-rules-directory")
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/generate_204", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/dns-query", answerDNS)
	mux.Handle("/rules/", http.StripPrefix("/rules/", http.FileServer(http.Dir(os.Args[3]))))
	server := &http.Server{Addr: ":443", Handler: mux, ReadHeaderTimeout: 3 * time.Second}
	log.Fatal(server.ListenAndServeTLS(os.Args[1], os.Args[2]))
}

func answerDNS(w http.ResponseWriter, r *http.Request) {
	var packet []byte
	var err error
	if r.Method == http.MethodPost {
		packet, err = io.ReadAll(io.LimitReader(r.Body, 4096))
	} else {
		packet, err = base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
	}
	if err != nil || len(packet) < 17 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	end := bytes.IndexByte(packet[12:], 0) + 17
	if end < 17 || end > len(packet) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	// A 30-second A record at the fixture's reachable address.
	result := append([]byte{}, packet[:2]...)
	result = append(result, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0)
	result = append(result, packet[12:end]...)
	result = append(result, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 200, 30, 1, 2)
	w.Header().Set("Content-Type", "application/dns-message")
	if _, err := w.Write(result); err != nil {
		log.Print(err)
	}
}
