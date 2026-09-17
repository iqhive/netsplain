package server

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"time"
)

// selfSignedValidity is how long the generated certificate is valid. It is
// regenerated on a Start when less than selfSignedRenewBefore remains, so a
// long-lived Server object that is stopped and started never serves an
// expired one.
const (
	selfSignedValidity    = 180 * 24 * time.Hour
	selfSignedRenewBefore = 24 * time.Hour
)

// selfSignedKeyBits fixes the RSA key size so TLS flight comparisons
// use a consistent certificate algorithm.
const selfSignedKeyBits = 2048

// newSelfSignedCertificate generates the server certificate and private key in memory.
func newSelfSignedCertificate() (tls.Certificate, error) {
	priv, err := rsa.GenerateKey(rand.Reader, selfSignedKeyBits)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("failed to generate private key: %w", err)
	}

	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("failed to generate serial number: %w", err)
	}

	notBefore := time.Now().Add(-time.Hour)
	template := x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			Organization: []string{"NetSplain Server"},
		},
		NotBefore:             notBefore,
		NotAfter:              notBefore.Add(selfSignedValidity),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		DNSNames:              []string{"localhost"},
	}

	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("failed to create certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("failed to parse generated certificate: %w", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv, Leaf: leaf}, nil
}

// selfSignedCertificate returns the Server's self-signed certificate,
// generating it on first use. The TLS listener and QUIC share it, so a
// start costs one RSA key generation instead of two. Callers hold s.mu
// (Start).
func (s *Server) selfSignedCertificate() (tls.Certificate, error) {
	if s.selfSigned != nil && s.selfSigned.Leaf != nil && time.Until(s.selfSigned.Leaf.NotAfter) > selfSignedRenewBefore {
		return *s.selfSigned, nil
	}
	cert, err := newSelfSignedCertificate()
	if err != nil {
		return tls.Certificate{}, err
	}
	s.selfSigned = &cert
	return cert, nil
}

// loadServerCertificate returns the certificate the TLS listener serves:
// the --tls-cert/--tls-key pair when both are given, otherwise the shared
// self-signed one. source describes it for the log. Callers hold s.mu.
func (s *Server) loadServerCertificate() (cert tls.Certificate, source string, err error) {
	if s.tlsCertFile != "" && s.tlsKeyFile != "" {
		cert, err = tls.LoadX509KeyPair(s.tlsCertFile, s.tlsKeyFile)
		if err != nil {
			return tls.Certificate{}, "", fmt.Errorf("failed to load TLS certificates: %w", err)
		}
		return cert, "certificate from " + s.tlsCertFile, nil
	}
	cert, err = s.selfSignedCertificate()
	if err != nil {
		return tls.Certificate{}, "", fmt.Errorf("failed to generate self-signed certificate: %w", err)
	}
	return cert, "self-signed certificate", nil
}

// quicCertificate returns the certificate QUIC serves: the TLS listener's
// when Start loaded one, so a client verifying certificates sees the same
// identity on both, otherwise the shared self-signed one. Callers hold s.mu.
func (s *Server) quicCertificate() (tls.Certificate, error) {
	if s.serverCert != nil {
		return *s.serverCert, nil
	}
	return s.selfSignedCertificate()
}

// tlsListenerConfig is the TLS-over-TCP listener's configuration: TLS 1.3
// only, as the client requires, with session tickets for resumption.
func tlsListenerConfig(cert tls.Certificate) *tls.Config {
	return &tls.Config{
		Certificates:           []tls.Certificate{cert},
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: false,
	}
}
