// SPDX-FileCopyrightText: 2026 OnoOS contributors
// SPDX-License-Identifier: GPL-2.0-or-later
//
// Interoperability peer for tools/tls-test.sh: Go's crypto/tls (Go 1.24+),
// an independent TLS 1.3 implementation with X25519MLKEM768.
//   go run gotls.go server ADDR CERT.pem KEY.pem   one connection, echoes one line
//   go run gotls.go client ADDR PIN.spki           pins the server's key, sends a line
// Both force X25519MLKEM768 only, so a successful handshake proves the hybrid
// key exchange interoperates.
package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"time"
)

func names(s *tls.ConnectionState) string {
	return fmt.Sprintf("version %#x, suite %s, group X25519MLKEM768 (the only one allowed)", s.Version, tls.CipherSuiteName(s.CipherSuite))
}

func main() {
	if len(os.Args) < 4 {
		fmt.Fprintln(os.Stderr, "usage: gotls server ADDR CERT KEY | client ADDR PIN")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "server":
		cert, err := tls.LoadX509KeyPair(os.Args[3], os.Args[4])
		if err != nil {
			panic(err)
		}
		l, err := net.Listen("tcp", os.Args[2])
		if err != nil {
			panic(err)
		}
		fmt.Println("gotls: listening")
		c, err := l.Accept()
		if err != nil {
			panic(err)
		}
		t := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}})
		t.SetDeadline(time.Now().Add(60 * time.Second))
		if err := t.Handshake(); err != nil {
			fmt.Println("gotls: handshake failed:", err)
			os.Exit(1)
		}
		s := t.ConnectionState()
		line, err := bufio.NewReader(t).ReadString('\n')
		if err != nil {
			fmt.Println("gotls: read failed:", err)
			os.Exit(1)
		}
		fmt.Printf("gotls: server: %s; got %q\n", names(&s), line)
		fmt.Fprintf(t, "echo %d: %s", len(line), line)
		t.Close()
	case "client":
		pin, err := os.ReadFile(os.Args[3])
		if err != nil {
			panic(err)
		}
		cfg := &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
			ServerName: "onoos.test", InsecureSkipVerify: true,
			VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
				if len(raw) == 0 {
					return errors.New("no certificate")
				}
				c, err := x509.ParseCertificate(raw[0])
				if err != nil {
					return err
				}
				if !bytes.Equal(c.RawSubjectPublicKeyInfo, pin) {
					return errors.New("server key not pinned")
				}
				return nil
			}}
		var t *tls.Conn
		for i := 0; i < 50; i++ {
			t, err = tls.Dial("tcp", os.Args[2], cfg)
			if err == nil {
				break
			}
			if _, ok := err.(*net.OpError); !ok {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if err != nil {
			fmt.Println("gotls: handshake failed:", err)
			os.Exit(1)
		}
		s := t.ConnectionState()
		fmt.Fprintf(t, "hello from Go\n")
		reply, err := bufio.NewReader(t).ReadString('\n')
		if err != nil {
			fmt.Println("gotls: read failed:", err)
			os.Exit(1)
		}
		fmt.Printf("gotls: client: %s; got %q\n", names(&s), reply)
		t.Close()
	}
}
