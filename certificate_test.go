package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func newOpt(h string) Opt {
	d, _ := time.ParseDuration("10s")
	opt := Opt{
		Hostname: h,
		SNI:      h,
		Timeout:  d,
		Port:     443,
		Crit:     14,
		TCP4:     true,
		TCP6:     false,
	}
	return opt
}

func retryWithVerfy(opt Opt, retry int) (string, error) {
	var err error
	var msg string
	for range retry {
		msg, err = opt.Verify()
		if err == nil {
			return msg, nil
		}
		// connection reset by peer, retry
		if errors.Is(err, net.ErrClosed) || errors.Is(err, net.ErrWriteToConnected) || strings.Contains(err.Error(), "connection reset by peer") {
			continue
		}
		return msg, err
	}
	return msg, err
}

func TestVerifyOK(t *testing.T) {
	opt := newOpt("badssl.com")
	_, err := retryWithVerfy(opt, 3)
	assert.NoError(t, err)
}

func TestWeakKeyExchange(t *testing.T) {
	opt := newOpt("static-rsa.badssl.com")
	_, err := retryWithVerfy(opt, 3)
	assert.NoError(t, err)
}

func TestVerifyExpired(t *testing.T) {
	{
		opt := newOpt("expired.badssl.com")
		_, err := retryWithVerfy(opt, 3)
		assert.Error(t, err)
	}
}
func TestVerifyWrongHost(t *testing.T) {
	{
		opt := newOpt("wrong.host.badssl.com")
		_, err := retryWithVerfy(opt, 3)
		assert.NoError(t, err)
	}
	{
		opt := newOpt("wrong.host.badssl.com")
		opt.VerifySNI = true
		_, err := retryWithVerfy(opt, 3)
		assert.Error(t, err)
	}
}

func TestVerifySelfSigned(t *testing.T) {
	{
		opt := newOpt("self-signed.badssl.com")
		_, err := retryWithVerfy(opt, 3)
		assert.NoError(t, err)
	}
	{
		opt := newOpt("self-signed.badssl.com")
		opt.VerifyChains = true
		_, err := retryWithVerfy(opt, 3)
		assert.Error(t, err)
	}
}

func TestVerifyUntrustRoot(t *testing.T) {
	{
		opt := newOpt("untrusted-root.badssl.com")
		_, err := retryWithVerfy(opt, 3)
		assert.NoError(t, err)
	}
	{
		opt := newOpt("untrusted-root.badssl.com")
		opt.VerifyChains = true
		_, err := retryWithVerfy(opt, 3)
		assert.Error(t, err)
	}
}

func TestVerifyIncompleteChain(t *testing.T) {
	{
		opt := newOpt("incomplete-chain.badssl.com")
		_, err := retryWithVerfy(opt, 3)
		assert.NoError(t, err)
	}
	{
		opt := newOpt("incomplete-chain.badssl.com")
		opt.VerifyChains = true
		_, err := retryWithVerfy(opt, 3)
		assert.NoError(t, err) // Incomplete chain should not cause an error when verifying chains
	}
}

func TestVerifyLeafSignedByTrustedRoot(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("SSL_CERT_FILE and SSL_CERT_DIR require Linux system roots")
	}
	if port := os.Getenv("TEST_VERIFY_LEAF_PORT"); port != "" {
		opt := newOpt("127.0.0.1")
		var err error
		opt.Port, err = strconv.Atoi(port)
		if err != nil {
			t.Fatal(err)
		}
		opt.VerifyChains = true
		_, err = opt.Verify()
		if os.Getenv("TEST_VERIFY_LEAF_TRUSTED") == "true" {
			if err != nil {
				t.Fatal(err)
			}
		} else if err == nil || !strings.Contains(err.Error(), "failed verify chains") {
			t.Fatalf("expected chain verification failure, got %v", err)
		}
		return
	}

	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	root := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "Test Root"},
		NotBefore:    now.Add(-time.Hour), NotAfter: now.AddDate(1, 0, 0),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, root, root, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	root, err = x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		NotBefore:    now.Add(-time.Hour), NotAfter: now.AddDate(0, 2, 0),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, root, &leafKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	rootFile := filepath.Join(dir, "root.pem")
	if err := os.WriteFile(rootFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER}), 0600); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}}}
	server.StartTLS()
	defer server.Close()

	emptyDir := t.TempDir()
	emptyFile := filepath.Join(emptyDir, "empty.pem")
	if err := os.WriteFile(emptyFile, nil, 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		rootFile string
		trusted  bool
	}{
		{"trusted root", rootFile, true},
		{"untrusted root", emptyFile, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestVerifyLeafSignedByTrustedRoot$")
			cmd.Env = append(os.Environ(),
				"SSL_CERT_FILE="+tc.rootFile,
				"SSL_CERT_DIR="+emptyDir,
				"TEST_VERIFY_LEAF_PORT="+strconv.Itoa(server.Listener.Addr().(*net.TCPAddr).Port),
				"TEST_VERIFY_LEAF_TRUSTED="+strconv.FormatBool(tc.trusted),
			)
			if output, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("leaf-only verification failed: %v\n%s", err, output)
			}
		})
	}
}
