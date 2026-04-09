package utils

import (
	"crypto/x509"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGenerateRootCA(t *testing.T) {
	cert, key, err := GenerateRootCA(time.Hour)
	require.NoError(t, err)
	assert.NotNil(t, cert)
	assert.NotNil(t, key)
	assert.True(t, cert.IsCA)
}

func TestGenerateCert(t *testing.T) {
	rootCert, rootKey, err := GenerateRootCA(time.Hour * 24)
	require.NoError(t, err)

	cert, key, err := GenerateCert(rootCert, rootKey, time.Hour, []string{"localhost", "127.0.0.1"}, x509.ExtKeyUsageServerAuth)
	require.NoError(t, err)
	assert.NotNil(t, cert)
	assert.NotNil(t, key)
	assert.Equal(t, []string{"localhost"}, cert.DNSNames)
	assert.Equal(t, 1, len(cert.IPAddresses))
	assert.Equal(t, "127.0.0.1", cert.IPAddresses[0].String())
}
