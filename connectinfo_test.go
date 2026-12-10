package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"math/big"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestConnectInfo(t *testing.T) {
	tests := []struct {
		name     string
		opt      Opt
		tlsState tlsState
		want     string
	}{
		{
			name: "without sni and tls details",
			opt:  Opt{Hostname: "example.com", Port: 443},
			want: "example.com port 443 sni -",
		},
		{
			name: "with sni only",
			opt:  Opt{Hostname: "192.0.2.1", Port: 8443, SNI: "example.com"},
			want: "192.0.2.1 port 8443 sni example.com",
		},
		{
			name:     "with all tls details",
			opt:      Opt{Hostname: "example.com", Port: 443, SNI: "example.com"},
			tlsState: tlsState{Version: "TLSv1.3", CipherSuite: "TLS_AES_128_GCM_SHA256", CurveName: "X25519"},
			want:     "example.com port 443 sni example.com version:TLSv1.3 cipher:TLS_AES_128_GCM_SHA256 curve:X25519",
		},
		{
			name:     "with partial tls details",
			opt:      Opt{Hostname: "example.com", Port: 443},
			tlsState: tlsState{Version: "TLSv1.2", CurveName: "P-256"},
			want:     "example.com port 443 sni - version:TLSv1.2 curve:P-256",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, tt.opt.connectInfo(tt.tlsState))
		})
	}
}

func TestCertificateInfo(t *testing.T) {
	rsaPub := &rsa.PublicKey{N: new(big.Int).Lsh(big.NewInt(1), 2047), E: 65537}
	ecdsaPub := &ecdsa.PublicKey{Curve: elliptic.P256()}
	ed25519Pub := ed25519.PublicKey(make([]byte, ed25519.PublicKeySize))

	tests := []struct {
		name     string
		tlsState tlsState
		want     string
	}{
		{
			name:     "rsa public key",
			tlsState: tlsState{PeerCertificates: []*x509.Certificate{{PublicKey: rsaPub, PublicKeyAlgorithm: x509.RSA}}},
			want:     "pubkey:RSA-2048",
		},
		{
			name:     "ecdsa public key",
			tlsState: tlsState{PeerCertificates: []*x509.Certificate{{PublicKey: ecdsaPub, PublicKeyAlgorithm: x509.ECDSA}}},
			want:     "pubkey:ECDSA P-256",
		},
		{
			name:     "other public key",
			tlsState: tlsState{PeerCertificates: []*x509.Certificate{{PublicKey: ed25519Pub, PublicKeyAlgorithm: x509.Ed25519}}},
			want:     "pubkey:Ed25519",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, new(Opt).certificateInfo(tt.tlsState))
		})
	}
}
