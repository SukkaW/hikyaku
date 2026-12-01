package proxy

import (
	"crypto/ed25519"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"time"
)

// QUICALPN is the TLS ALPN token for Hikyaku's QUIC transport binding, version 0.
const QUICALPN = "hikyaku-0"

var (
	quicSalt          = []byte("hikyaku quic v0")
	quicCertNotBefore = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	quicCertNotAfter  = time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)
	errBadPeerKey     = errors.New("hikyaku: unexpected peer certificate public key")
)

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// deriveQUICKeypair derives deterministic Ed25519 keypairs for server and client
// authentication from the pre-shared key.
func deriveQUICKeypairs(psk []byte) (serverPriv, clientPriv ed25519.PrivateKey) {
	serverSeed := hkdfKey(psk, quicSalt, "hikyaku quic server key")
	clientSeed := hkdfKey(psk, quicSalt, "hikyaku quic client key")
	return ed25519.NewKeyFromSeed(serverSeed), ed25519.NewKeyFromSeed(clientSeed)
}

func selfSignedEd25519Cert(priv ed25519.PrivateKey, serial int64, extKeyUsage x509.ExtKeyUsage) (tls.Certificate, error) {
	pub := priv.Public().(ed25519.PublicKey)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: "hikyaku"},
		NotBefore:             quicCertNotBefore,
		NotAfter:              quicCertNotAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{extKeyUsage},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(zeroReader{}, tmpl, tmpl, pub, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
		Leaf:        leaf,
	}, nil
}

func verifyPinnedEd25519(expected ed25519.PublicKey) func([][]byte, [][]*x509.Certificate) error {
	return func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		if len(rawCerts) != 1 {
			return errBadPeerKey
		}
		cert, err := x509.ParseCertificate(rawCerts[0])
		if err != nil {
			return err
		}
		pub, ok := cert.PublicKey.(ed25519.PublicKey)
		if !ok || subtle.ConstantTimeCompare(pub, expected) != 1 {
			return errBadPeerKey
		}
		return nil
	}
}

// QUICServerTLSConfig builds a TLS 1.3 mTLS config whose server and expected client
// Ed25519 certificates are derived deterministically in memory from psk.
func QUICServerTLSConfig(psk []byte) (*tls.Config, error) {
	serverPriv, clientPriv := deriveQUICKeypairs(psk)
	serverCert, err := selfSignedEd25519Cert(serverPriv, 1, x509.ExtKeyUsageServerAuth)
	if err != nil {
		return nil, err
	}
	expectedClientPub := clientPriv.Public().(ed25519.PublicKey)
	return &tls.Config{
		MinVersion:            tls.VersionTLS13,
		NextProtos:            []string{QUICALPN},
		Certificates:          []tls.Certificate{serverCert},
		ClientAuth:            tls.RequireAnyClientCert,
		VerifyPeerCertificate: verifyPinnedEd25519(expectedClientPub),
	}, nil
}

// QUICClientTLSConfig builds a TLS 1.3 mTLS config whose client and expected server
// Ed25519 certificates are derived deterministically in memory from psk.
func QUICClientTLSConfig(psk []byte, cache tls.ClientSessionCache) (*tls.Config, error) {
	serverPriv, clientPriv := deriveQUICKeypairs(psk)
	clientCert, err := selfSignedEd25519Cert(clientPriv, 2, x509.ExtKeyUsageClientAuth)
	if err != nil {
		return nil, err
	}
	expectedServerPub := serverPriv.Public().(ed25519.PublicKey)
	return &tls.Config{
		MinVersion:            tls.VersionTLS13,
		NextProtos:            []string{QUICALPN},
		ServerName:            "hikyaku",
		Certificates:          []tls.Certificate{clientCert},
		InsecureSkipVerify:    true,
		ClientSessionCache:    cache,
		VerifyPeerCertificate: verifyPinnedEd25519(expectedServerPub),
	}, nil
}
