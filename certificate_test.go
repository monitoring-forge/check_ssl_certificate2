package main

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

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

func TestCheckPublicAddress(t *testing.T) {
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
		{"[64:ff9b::808:808]:443", false},
		{"[::ffff:127.0.0.1]:443", false},
		{"[::ffff:10.0.0.1]:443", false},
		{"not-an-ip:443", false},
		{"invalid", false},
	}
	for _, tt := range tests {
		t.Run(tt.address, func(t *testing.T) {
			err := checkPublicAddress(context.Background(), "tcp", tt.address, nil)
			if !tt.allowed {
				assert.Error(t, err)
				return
			}
			assert.NoError(t, err)
		})
	}
}

func TestCheckAddressLocalInterface(t *testing.T) {
	// グローバルユニキャストであっても自身のインターフェースに付いたIPは拒否する
	local := map[netip.Addr]struct{}{
		netip.MustParseAddr("2001:db8::1"): {},
		netip.MustParseAddr("8.8.8.8"):     {},
	}
	err := checkAddress(netip.MustParseAddr("2001:db8::1"), local)
	assert.ErrorContains(t, err, "local interface IP")

	err = checkAddress(netip.MustParseAddr("8.8.8.8"), local)
	assert.ErrorContains(t, err, "local interface IP")

	assert.NoError(t, checkAddress(netip.MustParseAddr("1.1.1.1"), local))
}

func TestLoadLocalIPs(t *testing.T) {
	ips, err := loadLocalIPs()
	require.NoError(t, err)

	// ループバックを持つホストでは必ず 127.0.0.1 が含まれる
	_, ok := ips[netip.MustParseAddr("127.0.0.1")]
	assert.True(t, ok)

	err = checkPublicAddress(context.Background(), "tcp", "127.0.0.1:443", nil)
	assert.ErrorContains(t, err, "paranoid mode")
}

func TestCheckPublicAddressInterfaceListError(t *testing.T) {
	orig := localIPs
	t.Cleanup(func() { localIPs = orig })
	localIPs = func() (map[netip.Addr]struct{}, error) {
		return nil, errors.New("getifaddrs failed")
	}

	// 判定できない場合は接続させない (fail closed)
	err := checkPublicAddress(context.Background(), "tcp", "8.8.8.8:443", nil)
	assert.ErrorContains(t, err, "getifaddrs failed")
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
			require.ErrorContains(t, err, "paranoid mode: connection to non-public IP")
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
