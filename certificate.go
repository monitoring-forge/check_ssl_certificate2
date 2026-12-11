package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"
)

type Opt struct {
	Timeout      time.Duration `long:"timeout" default:"10s" description:"Timeout to wait for connection"`
	Hostname     string        `short:"H" long:"hostname" description:"IP address or Host name" default:"127.0.0.1"`
	Port         int           `short:"p" long:"port" description:"Port number" default:"443"`
	SNI          string        `long:"sni" description:"sepecify hostname for SNI"`
	VerifySNI    bool          `long:"verify-sni" description:"verify sni hostname"`
	VerifyChains bool          `long:"verify-chains" description:"verify all certificate chains"`
	Crit         int64         `short:"c" long:"critical" default:"14" description:"The critical threshold in days before expiry"`
	TCP4         bool          `short:"4" description:"use tcp4 only"`
	TCP6         bool          `short:"6" description:"use tcp6 only"`
	Paranoid     bool          `long:"paranoid" description:"reject local and private connection addresses"`
	Version      bool          `short:"v" long:"version" description:"Show version"`

	// roots overrides the trusted roots used to verify chains.
	// When nil, the system root CAs are used.
	roots *x509.CertPool
}

// cipherSuitesWithRSAKEX follows crypto/tls's cipher suite preference order,
// with the legacy RSA key exchange suites enabled for compatibility.
// The standard library's preference order is unexported, so keep this list
// local. Do not add the disabled 3DES, RC4, or CBC_SHA256 suites here.
var cipherSuitesWithRSAKEX = []uint16{
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
	tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
	tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
	tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
	tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_RSA_WITH_AES_128_CBC_SHA,
	tls.TLS_RSA_WITH_AES_256_CBC_SHA,
}

var tlsCurves = []tls.CurveID{
	tls.X25519MLKEM768,
	tls.SecP256r1MLKEM768,
	tls.SecP384r1MLKEM1024,
	tls.X25519,
	tls.CurveP384,
	tls.CurveP521,
	tls.CurveP256,
}

type tlsState struct {
	CipherSuite      string
	PeerCertificates []*x509.Certificate
	Version          string
	CurveName        string
	err              error
}

var nonPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("fec0::/10"),
}

// localIPs returns the IP addresses assigned to the host's own interfaces,
// like getifaddrs(3), so a connection back to the host itself is rejected even
// when the address is globally routable.
var localIPs = sync.OnceValues(loadLocalIPs)

func loadLocalIPs() (map[netip.Addr]struct{}, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("failed to list network interfaces: %w", err)
	}
	ips := make(map[netip.Addr]struct{})
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			return nil, fmt.Errorf("failed to list addresses of %s: %w", iface.Name, err)
		}
		for _, addr := range addrs {
			ipnet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(ipnet.IP)
			if !ok {
				continue
			}
			ips[ip.Unmap()] = struct{}{}
		}
	}
	return ips, nil
}

// checkPublicAddress is used as net.Dialer.ControlContext to reject
// connections to non-public IPs after name resolution and before connecting.
func checkPublicAddress(_ context.Context, _, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("invalid connection address %q: %w", address, err)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("invalid connection IP %q: %w", host, err)
	}
	local, err := localIPs()
	if err != nil {
		return fmt.Errorf("paranoid mode: failed to list local interface addresses: %w", err)
	}
	return checkAddress(ip.WithZone("").Unmap(), local)
}

func checkAddress(ip netip.Addr, local map[netip.Addr]struct{}) error {
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return fmt.Errorf("paranoid mode: connection to non-public IP %s is forbidden", ip)
	}
	for _, prefix := range nonPublicPrefixes {
		if prefix.Contains(ip) {
			return fmt.Errorf("paranoid mode: connection to non-public IP %s is forbidden", ip)
		}
	}
	if _, ok := local[ip]; ok {
		return fmt.Errorf("paranoid mode: connection to local interface IP %s is forbidden", ip)
	}
	return nil
}

func (opt *Opt) dialer() *net.Dialer {
	dialer := &net.Dialer{
		Timeout:   opt.Timeout,
		KeepAlive: 30 * time.Second,
		DualStack: true,
	}
	if opt.Paranoid {
		dialer.ControlContext = checkPublicAddress
	}
	return dialer
}

func (opt *Opt) Fetch() (tlsState, error) {
	ctx, cancel := context.WithTimeout(context.Background(), opt.Timeout)
	defer cancel()
	ch := make(chan tlsState, 1)

	go func() {
		tlsConfig := &tls.Config{
			// only used for fetching the certificate, so we don't need to verify it here
			InsecureSkipVerify: true, // NOSONAR
			CipherSuites:       cipherSuitesWithRSAKEX,
			CurvePreferences:   tlsCurves,
		}
		if opt.SNI != "" {
			tlsConfig.ServerName = opt.SNI
		}
		dialer := opt.dialer()
		tcpMode := "tcp"
		if opt.TCP4 {
			tcpMode = "tcp4"
		}
		if opt.TCP6 {
			tcpMode = "tcp6"
		}
		conn, err := dialer.DialContext(ctx, tcpMode, net.JoinHostPort(opt.Hostname, fmt.Sprintf("%d", opt.Port)))
		if err != nil {
			ch <- tlsState{err: err}
			return
		}
		defer func() {
			_ = conn.Close()
		}()
		tlsconn := tls.Client(conn, tlsConfig)
		err = tlsconn.Handshake()
		if err != nil {
			ch <- tlsState{err: err}
			return
		}
		defer func() {
			_ = tlsconn.Close()
		}()
		state := tlsconn.ConnectionState()

		tlsState := tlsState{
			CipherSuite:      tls.CipherSuiteName(state.CipherSuite),
			PeerCertificates: state.PeerCertificates,
			Version:          strings.ReplaceAll(tls.VersionName(state.Version), "TLS ", "TLSv"),
			CurveName:        "",
			err:              nil,
		}
		curveID := state.CurveID
		if curveID != 0 {
			tlsState.CurveName = curveID.String()
		}

		ch <- tlsState
	}()

	var tlsState tlsState
	var err error
	select {
	case tlsState = <-ch:
		err = tlsState.err
	case <-ctx.Done():
		err = fmt.Errorf("connection or tls handshake timeout")
	}
	if err == nil && len(tlsState.PeerCertificates) == 0 {
		err = fmt.Errorf("failed to fetch certificate from target host")
	}
	if err != nil {
		return tlsState, err
	}

	return tlsState, nil
}

func (opt *Opt) Verify() (string, error) {
	start := time.Now()
	tlsState, err := opt.Fetch()
	displayServer := opt.connectInfo(tlsState)

	if err != nil {
		return "", fmt.Errorf("SSL CERTIFICATE CRITICAL: %w on %s", err, displayServer)
	}

	displayServer += " " + opt.certificateInfo(tlsState)

	if errVerifyChains := opt.verifyChains(tlsState); errVerifyChains != nil {
		return "", fmt.Errorf("%w on %s", errVerifyChains, displayServer)
	}

	if errVerifyHostname := opt.verifySNI(tlsState); errVerifyHostname != nil {
		return "", fmt.Errorf("%w on %s", errVerifyHostname, displayServer)
	}

	absRemain, endDate, errExpiration := opt.verifyExpiration(tlsState)
	if errExpiration != nil {
		return "", fmt.Errorf("%w on %s", errExpiration, displayServer)
	}
	duration := time.Since(start)

	okMsg := fmt.Sprintf(
		`SSL CERTIFICATE OK - %d day(s) left for this certificate. end date is [%s] on %s|time=%fs;;;0.000000;%f`,
		absRemain,
		endDate,
		displayServer,
		duration.Seconds(),
		opt.Timeout.Seconds(),
	)

	return okMsg, nil
}
