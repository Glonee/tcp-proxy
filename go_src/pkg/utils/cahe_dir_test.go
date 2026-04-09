package utils

import (
	"os"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestHomeDir(t *testing.T) {
	home := HomeDir()
	assert.NotEmpty(t, home)

	if runtime.GOOS != "windows" {
		oldHome := os.Getenv("HOME")
		os.Unsetenv("HOME")
		assert.Equal(t, "/", HomeDir())
		os.Setenv("HOME", oldHome)
	}
}

func TestCacheDir(t *testing.T) {
	cache := CacheDir("test-app")
	assert.NotEmpty(t, cache)
	assert.Contains(t, cache, "test-app")

	if runtime.GOOS != "windows" && runtime.GOOS != "darwin" {
		os.Setenv("XDG_CACHE_HOME", "/tmp/cache")
		assert.Equal(t, "/tmp/cache/test-app", CacheDir("test-app"))
		os.Unsetenv("XDG_CACHE_HOME")
		assert.Contains(t, CacheDir("test-app"), ".cache/test-app")
	}
}
