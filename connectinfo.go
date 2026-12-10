package main

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"fmt"
)

func (opt *Opt) connectInfo(tlsState tlsState) string {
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
	return displayServer
}

func (opt *Opt) certificateInfo(tlsState tlsState) string {
	certInfo := ""
	cert := tlsState.PeerCertificates[0]
	pubkeyAlgo := cert.PublicKeyAlgorithm.String()
	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		certInfo += fmt.Sprintf("pubkey:%s-%d", pubkeyAlgo, pub.Size()*8)
	case *ecdsa.PublicKey:
		certInfo += fmt.Sprintf("pubkey:%s P-%d", pubkeyAlgo, pub.Params().BitSize)
	default:
		certInfo += fmt.Sprintf("pubkey:%s", pubkeyAlgo)
	}
	return certInfo
}
