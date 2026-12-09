package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"strings"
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
	Version      bool          `short:"v" long:"version" description:"Show version"`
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
		dialer := &net.Dialer{
			Timeout:   opt.Timeout,
			KeepAlive: 30 * time.Second,
			DualStack: true,
		}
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
	displaySNI := opt.SNI
	if displaySNI == "" {
		displaySNI = "-"
	}
	displayServer := fmt.Sprintf(`%s port %d sni %s`, opt.Hostname, opt.Port, displaySNI)
	if tlsState.Version != "" {
		displayServer += " version:" + tlsState.Version
	}
	if tlsState.CipherSuite != "" {
		displayServer += " cipher:" + tlsState.CipherSuite
	}
	if tlsState.CurveName != "" {
		displayServer += " curve:" + tlsState.CurveName
	}

	if err != nil {
		return "", fmt.Errorf("SSL CERTIFICATE CRITICAL: %w on %s", err, displayServer)
	}

	cert := tlsState.PeerCertificates[0]
	if opt.VerifyChains {
		if len(tlsState.PeerCertificates) <= 1 {
			return "", fmt.Errorf("SSL CERTIFICATE CRITICAL: incomplete chain on %s", displayServer)
		}
		verifyOpt := x509.VerifyOptions{
			CurrentTime:   time.Now(),
			Intermediates: x509.NewCertPool(),
		}
		for _, c := range tlsState.PeerCertificates[1:] {
			verifyOpt.Intermediates.AddCert(c)
		}
		verifiedChains, errVerify := tlsState.PeerCertificates[0].Verify(verifyOpt)
		if errVerify != nil {
			return "", fmt.Errorf("SSL CERTIFICATE CRITICAL: failed verify chains [%w] on %s", errVerify, displayServer)
		}
		if len(verifiedChains) == 0 {
			return "", fmt.Errorf("SSL CERTIFICATE CRITICAL: failed verify chains [%v] on %s", "no verified chains", displayServer)
		}
	}

	if opt.VerifySNI {
		if errVerifyHostname := cert.VerifyHostname(opt.SNI); errVerifyHostname != nil {
			return "", fmt.Errorf("SSL CERTIFICATE CRITICAL: failed verify hostname [%w] on %s", errVerifyHostname, displayServer)
		}
	}

	duration := time.Since(start)

	daysRemain := int64(cert.NotAfter.Sub(time.Now().UTC()).Hours() / 24)
	absRemain := daysRemain
	if absRemain < 0 {
		absRemain = absRemain * -1
	}
	endDate := cert.NotAfter.String()
	if daysRemain < 0 {
		return "", fmt.Errorf("SSL CERTIFICATE CRITICAL: this certificate expired %d day(s) ago. end date is [%s] on %s", absRemain, endDate, displayServer)
	}
	if daysRemain < opt.Crit {
		return "", fmt.Errorf("SSL CERTIFICATE CRITICAL: only %d left for this certificate. end date is [%s] on %s", absRemain, endDate, displayServer)
	}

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
