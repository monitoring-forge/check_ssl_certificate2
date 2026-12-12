package main

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/monitoring-forge/egressguard"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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

func TestParanoidDialer(t *testing.T) {
	opt := Opt{Paranoid: true}
	dialer, err := opt.dialer()
	require.NoError(t, err)
	tests := []struct {
		address string
		allowed bool
	}{
		{"8.8.8.8:443", true},
		{"[2606:4700:4700::1111]:443", true},
		{"[::ffff:8.8.8.8]:443", true},
		{"127.0.0.1:443", false},
		{"10.0.0.1:443", false},
		{"172.31.0.1:443", false},
		{"192.168.1.1:443", false},
		{"169.254.169.254:443", false},
		{"100.64.0.1:443", false},
		{"0.1.2.3:443", false},
		{"240.0.0.1:443", false},
		{"224.0.0.1:443", false},
		{"[::1]:443", false},
		{"[::]:443", false},
		{"[fc00::1]:443", false},
		{"[fe80::1%lo0]:443", false},
		{"[fec0::1]:443", false},
		{"[64:ff9b::808:808]:443", true},
		{"[64:ff9b::808:808%lo0]:443", true},
		{"[64:ff9b::a00:1]:443", false},
		{"[64:ff9b::a00:1%lo0]:443", false},
		{"[fc00::1%lo0]:443", false},
		{"[::ffff:127.0.0.1]:443", false},
		{"[::ffff:10.0.0.1]:443", false},
		{"not-an-ip:443", false},
		{"invalid", false},
	}
	for _, tt := range tests {
		t.Run(tt.address, func(t *testing.T) {
			err := dialer.ControlContext(context.Background(), "tcp", tt.address, nil)
			if !tt.allowed {
				assert.Error(t, err)
				return
			}
			assert.NoError(t, err)
		})
	}
}

func TestParanoidDialerLocalInterface(t *testing.T) {
	addresses, err := net.InterfaceAddrs()
	require.NoError(t, err)
	defaultGuard, err := egressguard.New()
	require.NoError(t, err)
	dialer, err := (&Opt{Paranoid: true}).dialer()
	require.NoError(t, err)
	for _, address := range addresses {
		ipnet, ok := address.(*net.IPNet)
		if !ok {
			continue
		}
		target := net.JoinHostPort(ipnet.IP.String(), "443")
		if defaultGuard.ControlContext(context.Background(), "tcp", target, nil) != nil {
			continue
		}
		err := dialer.ControlContext(context.Background(), "tcp", target, nil)
		require.ErrorIs(t, err, egressguard.ErrBlocked)
		return
	}
	t.Skip("no interface address outside the default blocked ranges")
}

func TestParanoidFetch(t *testing.T) {
	server := httptest.NewTLSServer(nil)
	defer server.Close()
	_, port, err := net.SplitHostPort(server.Listener.Addr().String())
	require.NoError(t, err)
	portNumber, err := strconv.Atoi(port)
	require.NoError(t, err)

	for _, host := range []string{"127.0.0.1", "localhost"} {
		t.Run(host, func(t *testing.T) {
			opt := newOpt(host)
			opt.Port = portNumber
			_, err := opt.Fetch()
			require.NoError(t, err)

			opt.Paranoid = true
			_, err = opt.Verify()
			require.ErrorContains(t, err, "SSL CERTIFICATE CRITICAL: ")
			require.ErrorIs(t, err, egressguard.ErrBlocked)
		})
	}
}

func retryWithVerfy(opt Opt) (string, error) {
	var err error
	var msg string
	for range 10 {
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
	_, err := retryWithVerfy(opt)
	assert.NoError(t, err)
}

func TestWeakKeyExchange(t *testing.T) {
	opt := newOpt("static-rsa.badssl.com")
	_, err := retryWithVerfy(opt)
	assert.NoError(t, err)
}

func TestVerifyExpired(t *testing.T) {
	{
		opt := newOpt("expired.badssl.com")
		_, err := retryWithVerfy(opt)
		assert.Error(t, err)
	}
}
func TestVerifyWrongHost(t *testing.T) {
	{
		opt := newOpt("wrong.host.badssl.com")
		_, err := retryWithVerfy(opt)
		assert.NoError(t, err)
	}
	{
		opt := newOpt("wrong.host.badssl.com")
		opt.VerifySNI = true
		_, err := retryWithVerfy(opt)
		assert.Error(t, err)
	}
}

func TestVerifySelfSigned(t *testing.T) {
	{
		opt := newOpt("self-signed.badssl.com")
		_, err := retryWithVerfy(opt)
		assert.NoError(t, err)
	}
	{
		opt := newOpt("self-signed.badssl.com")
		opt.VerifyChains = true
		_, err := retryWithVerfy(opt)
		assert.Error(t, err)
	}
}

func TestVerifyUntrustRoot(t *testing.T) {
	{
		opt := newOpt("untrusted-root.badssl.com")
		_, err := retryWithVerfy(opt)
		assert.NoError(t, err)
	}
	{
		opt := newOpt("untrusted-root.badssl.com")
		opt.VerifyChains = true
		_, err := retryWithVerfy(opt)
		assert.Error(t, err)
	}
}

func TestIncompleteChain(t *testing.T) {
	{
		opt := newOpt("incomplete-chain.badssl.com")
		_, err := retryWithVerfy(opt)
		assert.NoError(t, err)
	}
	{
		opt := newOpt("incomplete-chain.badssl.com")
		opt.VerifyChains = true
		opt.roots = x509.NewCertPool() // empty pool to simulate incomplete chain
		_, err := retryWithVerfy(opt)
		assert.Error(t, err)
	}
}
