package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"

	"github.com/phuslu/chrometls"
	"github.com/phuslu/chrometls/http2"
)

func newHTTPClient(opts options, jar *cookieJar) (*http.Client, func(), error) {
	rawDialer := &net.Dialer{
		Timeout:   opts.timeout,
		KeepAlive: -1,
		Control:   chrometls.TCPDialerControl,
	}
	tlsDialer := &chrometls.Dialer{
		NetDialer: rawDialer,
		Config: &chrometls.Config{
			NextProtos:         []string{http2.NextProtoTLS},
			InsecureSkipVerify: opts.insecure,
			ClientSessionCache: chrometls.NewLRUClientSessionCache(64),
		},
	}
	if err := tlsDialer.Init(); err != nil {
		return nil, func() {}, err
	}

	transport := &http2.Transport{
		DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
			conn, err := tlsDialer.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			if protocol := conn.(*chrometls.Conn).NegotiatedProtocol(); protocol != http2.NextProtoTLS {
				_ = conn.Close()
				return nil, fmt.Errorf("server negotiated %q instead of h2", protocol)
			}
			return conn, nil
		},
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   opts.timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if opts.noRedirect || opts.maxRedirects == 0 {
				return http.ErrUseLastResponse
			}
			if len(via) >= opts.maxRedirects {
				return fmt.Errorf("stopped after %d redirects", opts.maxRedirects)
			}
			if req.URL.Scheme != "https" {
				return errors.New("redirected to a non-HTTPS URL")
			}
			return nil
		},
	}
	if jar != nil {
		client.Jar = jar
	}
	closeClient := func() {
		transport.CloseIdleConnections()
		_ = tlsDialer.Close()
	}
	return client, closeClient, nil
}

func withChromeRequestProfile(req *http.Request) *http.Request {
	return req.WithContext(http2.WithRequestOptions(req.Context(), http2.RequestOptions{
		ChromeProfile: http2.ChromeRequestProfileNavigation,
	}))
}
