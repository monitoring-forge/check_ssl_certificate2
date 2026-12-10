package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

type testCertChain struct {
	intermediate *x509.Certificate
	leaf         *x509.Certificate
	roots        *x509.CertPool
}

// tlsState mimics a server sending the leaf and intermediate certificates.
func (c *testCertChain) tlsState() tlsState {
	peerCertificates := []*x509.Certificate{c.leaf}
	if c.intermediate != nil {
		peerCertificates = append(peerCertificates, c.intermediate)
	}
	return tlsState{PeerCertificates: peerCertificates}
}

// leafOnlyTLSState mimics a server omitting its intermediate certificates.
func (c *testCertChain) leafOnlyTLSState() tlsState {
	return tlsState{PeerCertificates: []*x509.Certificate{c.leaf}}
}

func newTestCertChain(t *testing.T, leafNotAfter time.Time, dnsNames []string, ipAddresses []net.IP) *testCertChain {
	t.Helper()
	return newTestCertChainWithIntermediate(t, leafNotAfter, dnsNames, ipAddresses, true)
}

// newTestLeafOnlyChain builds a chain whose leaf is signed directly by the root,
// so a server can present a chain consisting of the leaf alone.
func newTestLeafOnlyChain(t *testing.T, leafNotAfter time.Time) *testCertChain {
	t.Helper()
	return newTestCertChainWithIntermediate(t, leafNotAfter, nil, nil, false)
}

func newTestCertChainWithIntermediate(t *testing.T, leafNotAfter time.Time, dnsNames []string, ipAddresses []net.IP, withIntermediate bool) *testCertChain {
	t.Helper()
	now := time.Now()
	newCA := func(serial int64, cn string, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber:          big.NewInt(serial),
			Subject:               pkix.Name{CommonName: cn},
			NotBefore:             now.Add(-time.Hour),
			NotAfter:              now.AddDate(1, 0, 0),
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign,
		}
		if parent == nil {
			parent, parentKey = tmpl, key
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return cert, key
	}

	root, rootKey := newCA(1, "Test Root CA", nil, nil)
	leafParent, leafParentKey := root, rootKey
	var intermediate *x509.Certificate
	if withIntermediate {
		intermediate, leafParentKey = newCA(2, "Test Intermediate CA", root, rootKey)
		leafParent = intermediate
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "Test Leaf"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     leafNotAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
		IPAddresses:  ipAddresses,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, leafParent, &leafKey.PublicKey, leafParentKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}

	roots := x509.NewCertPool()
	roots.AddCert(root)
	return &testCertChain{intermediate: intermediate, leaf: leaf, roots: roots}
}

// notAfterInDays returns a NotAfter that yields exactly the given remaining days,
// regardless of the time elapsed between building and checking the certificate.
func notAfterInDays(days int) time.Time {
	offset := time.Minute
	if days < 0 {
		offset = -time.Minute
	}
	return time.Now().UTC().Add(time.Duration(days)*24*time.Hour + offset)
}

func TestVerifyChains(t *testing.T) {
	validChain := newTestCertChain(t, notAfterInDays(30), []string{"example.com"}, nil)
	expiredChain := newTestCertChain(t, notAfterInDays(-5), []string{"example.com"}, nil)
	leafOnlyChain := newTestLeafOnlyChain(t, notAfterInDays(30))
	emptyRoots := x509.NewCertPool()

	tests := []struct {
		name         string
		verifyChains bool
		roots        *x509.CertPool
		tlsState     tlsState
		wantErr      string
	}{
		{
			name:     "disabled ignores untrusted chain",
			tlsState: validChain.tlsState(),
			roots:    emptyRoots,
		},
		{
			name:         "trusted chain",
			verifyChains: true,
			tlsState:     validChain.tlsState(),
			roots:        validChain.roots,
		},
		{
			name:         "untrusted root",
			verifyChains: true,
			tlsState:     validChain.tlsState(),
			roots:        emptyRoots,
			wantErr:      "failed verify chains",
		},
		{
			name:         "expired certificate",
			verifyChains: true,
			tlsState:     expiredChain.tlsState(),
			roots:        expiredChain.roots,
			wantErr:      "failed verify chains",
		},
		{
			name:         "leaf only chain signed by trusted root",
			verifyChains: true,
			tlsState:     leafOnlyChain.leafOnlyTLSState(),
			roots:        leafOnlyChain.roots,
		},
		{
			name:         "leaf only chain signed by untrusted root",
			verifyChains: true,
			tlsState:     leafOnlyChain.leafOnlyTLSState(),
			roots:        emptyRoots,
			wantErr:      "failed verify chains",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := (&Opt{VerifyChains: tt.verifyChains, roots: tt.roots}).verifyChains(tt.tlsState)
			if tt.wantErr == "" {
				assert.NoError(t, err)
				return
			}
			assert.ErrorContains(t, err, tt.wantErr)
		})
	}
}

func TestVerifySNI(t *testing.T) {
	chain := newTestCertChain(t, notAfterInDays(30), []string{"example.com"}, []net.IP{net.ParseIP("127.0.0.1")})

	tests := []struct {
		name      string
		verifySNI bool
		sni       string
		wantErr   string
	}{
		{
			name: "disabled ignores mismatch",
			sni:  "other.example.com",
		},
		{
			name:      "matching dns name",
			verifySNI: true,
			sni:       "example.com",
		},
		{
			name:      "matching ip address",
			verifySNI: true,
			sni:       "127.0.0.1",
		},
		{
			name:      "mismatching dns name",
			verifySNI: true,
			sni:       "other.example.com",
			wantErr:   "failed verify hostname",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := (&Opt{VerifySNI: tt.verifySNI, SNI: tt.sni}).verifySNI(chain.tlsState())
			if tt.wantErr == "" {
				assert.NoError(t, err)
				return
			}
			assert.ErrorContains(t, err, tt.wantErr)
		})
	}
}

func TestVerifyExpiration(t *testing.T) {
	tests := []struct {
		name       string
		days       int
		crit       int64
		wantRemain int64
		wantErr    string
	}{
		{
			name:       "enough days left",
			days:       30,
			crit:       14,
			wantRemain: 30,
		},
		{
			name:       "exactly on critical threshold",
			days:       14,
			crit:       14,
			wantRemain: 14,
		},
		{
			name:       "within critical threshold",
			days:       10,
			crit:       14,
			wantRemain: 10,
			wantErr:    "only 10 left for this certificate",
		},
		{
			name:       "expired",
			days:       -5,
			crit:       14,
			wantRemain: -5,
			wantErr:    "this certificate expired 5 day(s) ago",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			chain := newTestCertChain(t, notAfterInDays(tt.days), []string{"example.com"}, nil)

			remain, endDate, err := (&Opt{Crit: tt.crit}).verifyExpiration(chain.tlsState())
			assert.Equal(t, tt.wantRemain, remain)
			assert.Equal(t, chain.leaf.NotAfter.String(), endDate)
			if tt.wantErr == "" {
				assert.NoError(t, err)
				return
			}
			assert.ErrorContains(t, err, tt.wantErr)
		})
	}
}
