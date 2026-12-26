// SPDX-License-Identifier: GPL-2.0-or-later

package unifiapi

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConsoleTLSVerification(t *testing.T) {
	const apiKey = "test-api-key"

	t.Run("rejects untrusted certificate", func(t *testing.T) {
		console := newTestConsole(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			io.WriteString(w, `{"data":[]}`)
		}))
		client, err := New(consoleHost(console), "default", apiKey, "")
		if err != nil {
			t.Fatal(err)
		}
		_, err = client.Devices()
		var untrusted x509.UnknownAuthorityError
		if !errors.As(err, &untrusted) {
			t.Fatalf("got %v, want an unknown authority error", err)
		}
	})

	t.Run("accepts configured private CA", func(t *testing.T) {
		gotKey := make(chan string, 1)
		console := newTestConsole(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotKey <- r.Header.Get("X-API-KEY")
			io.WriteString(w, `{"data":[]}`)
		}))
		client, err := New(consoleHost(console), "default", apiKey, consoleCAFile(t, console))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.Devices(); err != nil {
			t.Fatal(err)
		}
		if got := <-gotKey; got != apiKey {
			t.Fatalf("got API key %q, want configured key", got)
		}
	})

	t.Run("rejects hostname mismatch", func(t *testing.T) {
		console := newTestConsole(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			io.WriteString(w, `{"data":[]}`)
		}))
		_, port, err := net.SplitHostPort(console.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		client, err := New("wrong.example:"+port, "default", apiKey, consoleCAFile(t, console))
		if err != nil {
			t.Fatal(err)
		}
		transport := client.http.Transport.(*http.Transport)
		transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			var dialer net.Dialer
			return dialer.DialContext(ctx, network, console.Listener.Addr().String())
		}
		_, err = client.Devices()
		var mismatch x509.HostnameError
		if !errors.As(err, &mismatch) {
			t.Fatalf("got %v, want a hostname error", err)
		}
	})

	t.Run("rejects invalid CA bundle", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "console-ca.pem")
		if err := os.WriteFile(path, []byte("not a certificate"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := New("console.invalid", "default", apiKey, path); err == nil {
			t.Fatal("invalid CA bundle was accepted")
		}
	})
}

func TestConsoleRedirectDoesNotForwardAPIKey(t *testing.T) {
	reached := make(chan struct{}, 1)
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		reached <- struct{}{}
	}))
	t.Cleanup(target.Close)

	const apiKey = "test-api-key"
	console := newTestConsole(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("X-API-KEY"); got != apiKey {
			t.Errorf("trusted console got API key %q, want configured key", got)
		}
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	client, err := New(consoleHost(console), "default", apiKey, consoleCAFile(t, console))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Devices(); err == nil || !strings.Contains(err.Error(), "HTTP 302") {
		t.Fatalf("got %v, want the redirect returned as HTTP 302", err)
	}
	select {
	case <-reached:
		t.Fatal("redirect target received the request")
	default:
	}
}

func newTestConsole(t *testing.T, handler http.Handler) *httptest.Server {
	t.Helper()
	console := httptest.NewTLSServer(handler)
	t.Cleanup(console.Close)
	return console
}

func consoleHost(console *httptest.Server) string {
	return strings.TrimPrefix(console.URL, "https://")
}

func consoleCAFile(t *testing.T, console *httptest.Server) string {
	t.Helper()
	b := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: console.Certificate().Raw})
	path := filepath.Join(t.TempDir(), "console-ca.pem")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}
