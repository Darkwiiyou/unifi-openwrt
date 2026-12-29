// SPDX-License-Identifier: GPL-2.0-or-later

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/url"
)

// checkInformEndpoint uses the same default ports as net/http. A TCP
// listener alone does not establish that the HTTPS controller is reachable.
func checkInformEndpoint(ctx context.Context, raw string, dial func(context.Context, string, string) (net.Conn, error), roots *x509.CertPool) error {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return fmt.Errorf("invalid HTTP(S) inform URL")
	}
	port := u.Port()
	if port == "" {
		port = "80"
		if u.Scheme == "https" {
			port = "443"
		}
	}
	conn, err := dial(ctx, "tcp", net.JoinHostPort(u.Hostname(), port))
	if err != nil {
		return err
	}
	defer conn.Close()
	if u.Scheme == "https" {
		// Verify the URL host even if the dialer uses a learned address.
		client := tls.Client(conn, &tls.Config{ServerName: u.Hostname(), RootCAs: roots})
		return client.HandshakeContext(ctx)
	}
	return nil
}
