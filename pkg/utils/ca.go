package utils

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math"
	"math/big"
	"net"
	"time"
)

func MakeupCert(priv *ecdsa.PrivateKey, pub crypto.PublicKey, parent *x509.Certificate, rootCA bool, valid time.Duration, DNSNames []string, keyUsage ...x509.ExtKeyUsage) (*x509.Certificate, error) {
	sn, _ := rand.Int(rand.Reader, big.NewInt(math.MaxInt64))
	now := time.Now()
	caTemplate := &x509.Certificate{
		Version:      3,
		SerialNumber: sn,
		NotBefore:    now,
		NotAfter:     now.Add(valid),
	}
	if rootCA {
		caTemplate.Subject = pkix.Name{CommonName: "WTF Root CA"}
		caTemplate.BasicConstraintsValid = true
		caTemplate.IsCA = true
		caTemplate.KeyUsage = x509.KeyUsageCRLSign | x509.KeyUsageCertSign
	} else {
		var dnsNames []string
		var ipAddresses []net.IP
		for _, name := range DNSNames {
			if ip := net.ParseIP(name); ip != nil {
				ipAddresses = append(ipAddresses, ip)
			} else {
				dnsNames = append(dnsNames, name)
			}
		}
		caTemplate.DNSNames = dnsNames
		caTemplate.IPAddresses = ipAddresses
		caTemplate.KeyUsage = x509.KeyUsageDigitalSignature
		caTemplate.ExtKeyUsage = keyUsage
	}
	if parent == nil {
		parent = caTemplate
	}
	certDER, err := x509.CreateCertificate(rand.Reader, caTemplate, parent, pub, priv)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, err
	}
	return cert, nil
}

func GenerateRootCA(valid time.Duration) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	cert, err := MakeupCert(priv, priv.Public(), nil, true, valid, nil)
	if err != nil {
		return nil, nil, err
	}
	return cert, priv, nil
}

func GenerateCert(rootCert *x509.Certificate, rootPriv *ecdsa.PrivateKey, valid time.Duration, serverNames []string, keyUsage ...x509.ExtKeyUsage) (*x509.Certificate, ed25519.PrivateKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	cert, err := MakeupCert(rootPriv, pub, rootCert, false, valid, serverNames, keyUsage...)
	if err != nil {
		return nil, nil, err
	}
	return cert, priv, nil
}
