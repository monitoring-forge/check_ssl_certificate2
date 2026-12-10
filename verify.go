package main

import (
	"crypto/x509"
	"fmt"
	"time"
)

func (opt *Opt) verifyChains(tlsState tlsState) error {
	if !opt.VerifyChains {
		return nil
	}
	verifyOpt := x509.VerifyOptions{
		CurrentTime:   time.Now(),
		Roots:         opt.roots,
		Intermediates: x509.NewCertPool(),
	}
	for i := 1; i < len(tlsState.PeerCertificates); i++ {
		verifyOpt.Intermediates.AddCert(tlsState.PeerCertificates[i])
	}
	verifiedChains, errVerify := tlsState.PeerCertificates[0].Verify(verifyOpt)
	if errVerify != nil {
		return fmt.Errorf("SSL CERTIFICATE CRITICAL: failed verify chains [%w]", errVerify)
	}
	if len(verifiedChains) == 0 {
		return fmt.Errorf("SSL CERTIFICATE CRITICAL: failed verify chains [%v]", "no verified chains")
	}
	return nil
}

func (opt *Opt) verifySNI(tlsState tlsState) error {
	if !opt.VerifySNI {
		return nil
	}
	if err := tlsState.PeerCertificates[0].VerifyHostname(opt.SNI); err != nil {
		return fmt.Errorf("SSL CERTIFICATE CRITICAL: failed verify hostname [%w]", err)
	}
	return nil
}

func (opt *Opt) verifyExpiration(tlsState tlsState) (int64, string, error) {
	daysRemain := int64(tlsState.PeerCertificates[0].NotAfter.Sub(time.Now().UTC()).Hours() / 24)
	absRemain := daysRemain
	if absRemain < 0 {
		absRemain = absRemain * -1
	}
	endDate := tlsState.PeerCertificates[0].NotAfter.String()
	if daysRemain < 0 {
		return daysRemain, endDate, fmt.Errorf("SSL CERTIFICATE CRITICAL: this certificate expired %d day(s) ago. end date is [%s]", absRemain, endDate)
	}
	if daysRemain < opt.Crit {
		return daysRemain, endDate, fmt.Errorf("SSL CERTIFICATE CRITICAL: only %d left for this certificate. end date is [%s]", absRemain, endDate)
	}
	return daysRemain, endDate, nil
}
