package session_test

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"github.com/n0madic/go-openvpn/internal/control"
	"github.com/n0madic/go-openvpn/internal/proto"
	"github.com/n0madic/go-openvpn/internal/session"
	"github.com/n0madic/go-openvpn/internal/tlscrypt"
	"github.com/n0madic/go-openvpn/internal/transport"
	"net/netip"
	"testing"
	"time"
)

func TestPolicyUpdateRevokesSession(t *testing.T) {
	for _, message := range []string{
		"PUSH_REPLY,app malformed,push-continuation 2",
		"PUSH_UPDATE,app malformed",
		"PUSH_RELOAD_ALL,app malformed",
		"PUSH_RELOAD_ALL",
		"PUSH_RELOAD_ALL app malformed",
		"",
	} {
		t.Run(message, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			defer cancel()
			var key [tlscrypt.StaticKeyLen]byte
			rand.Read(key[:])
			wrap, _ := tlscrypt.New(key, tlscrypt.DirectionNormal)
			clientTr, serverTr := transport.MemoryPair()
			cert, pool := genSelfSignedCert(t)
			trigger := make(chan struct{})
			serverDone := make(chan error, 1)
			go func() {
				conn, e := minimalServerHandshake(ctx, serverTr, wrap, cert, t)
				if e != nil {
					serverDone <- e
					return
				}
				defer conn.Close()
				select {
				case <-trigger:
				case <-ctx.Done():
					serverDone <- ctx.Err()
					return
				}
				if message != "" {
					e = control.WriteControlMessage(conn, message)
				}
				serverDone <- e
			}()
			s, e := session.DialWithTransport(ctx, session.Config{Network: "memory", RemoteAddr: "memB", TLSConfig: &tls.Config{ServerName: "localhost", RootCAs: pool}, TLSCryptV1: key[:], RestartOnPush: true}, clientTr)
			if e != nil {
				t.Fatal(e)
			}
			defer s.Close()
			close(trigger)
			select {
			case <-s.Done():
				if s.CloseErr() == nil {
					t.Fatal("no restart reason")
				}
			case <-ctx.Done():
				t.Fatal("policy update left session active")
			}
			if e := <-serverDone; e != nil {
				t.Fatal(e)
			}
		})
	}
}

func TestPushReloadAllInPlace(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	var key [tlscrypt.StaticKeyLen]byte
	rand.Read(key[:])
	wrap, _ := tlscrypt.New(key, tlscrypt.DirectionNormal)
	clientTr, serverTr := transport.MemoryPair()
	cert, pool := genSelfSignedCert(t)
	sendReload := make(chan struct{})
	doneReload := make(chan struct{})
	serverDone := make(chan error, 1)
	go func() {
		conn, e := minimalServerHandshake(ctx, serverTr, wrap, cert, t)
		if e != nil {
			serverDone <- e
			return
		}
		defer conn.Close()
		select {
		case <-sendReload:
		case <-ctx.Done():
			serverDone <- ctx.Err()
			return
		}
		for _, msg := range []string{
			"PUSH_RELOAD_ALL,dhcp-option DNS 8.8.8.8,app [addr:192.0.2.10/32][proto:tcp port:443],push-continuation 2",
			"PUSH_RELOAD_ALL,dhcp-option DNS 8.8.4.4,app [domain:svc.test][proto:tcp port:443],push-continuation 1",
			"PUSH_RELOAD_ALL,dhcp-option DNS 1.1.1.1,app [addr:192.0.2.20/32][proto:tcp port:8443]",
		} {
			if e = control.WriteControlMessage(conn, msg); e != nil {
				serverDone <- e
				return
			}
		}
		select {
		case <-doneReload:
		case <-ctx.Done():
		}
		serverDone <- nil
	}()
	reloads := make(chan proto.PushReply, 4)
	s, e := session.DialWithTransport(ctx, session.Config{
		Network:       "memory",
		RemoteAddr:    "memB",
		TLSConfig:     &tls.Config{ServerName: "localhost", RootCAs: pool},
		TLSCryptV1:    key[:],
		RestartOnPush: true,
		OnPushReload: func(pr proto.PushReply) error {
			reloads <- pr
			return nil
		},
	}, clientTr)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	close(sendReload)

	var first, second proto.PushReply
	select {
	case first = <-reloads:
	case <-s.Done():
		t.Fatalf("session closed unexpectedly: %v", s.CloseErr())
	case <-ctx.Done():
		t.Fatal("timed out waiting for first reload")
	}
	if len(first.DNS) != 2 || first.DNS[0] != netip.MustParseAddr("8.8.8.8") || first.DNS[1] != netip.MustParseAddr("8.8.4.4") {
		t.Fatalf("unexpected first DNS: %+v", first.DNS)
	}
	if first.Raw != "dhcp-option DNS 8.8.8.8,app [addr:192.0.2.10/32][proto:tcp port:443],dhcp-option DNS 8.8.4.4,app [domain:svc.test][proto:tcp port:443]" {
		t.Fatalf("unexpected first raw: %q", first.Raw)
	}
	select {
	case second = <-reloads:
	case <-s.Done():
		t.Fatalf("session closed unexpectedly before second reload: %v", s.CloseErr())
	case <-ctx.Done():
		t.Fatal("timed out waiting for second reload")
	}
	if len(second.DNS) != 1 || second.DNS[0] != netip.MustParseAddr("1.1.1.1") {
		t.Fatalf("unexpected second DNS: %+v", second.DNS)
	}
	select {
	case <-s.Done():
		t.Fatalf("session should stay alive after valid PUSH_RELOAD_ALL: %v", s.CloseErr())
	case <-time.After(150 * time.Millisecond):
	}
	close(doneReload)
	if e := <-serverDone; e != nil {
		t.Fatal(e)
	}
}

func TestPushReloadAllFailClosed(t *testing.T) {
	for _, tc := range []struct {
		name       string
		msgs       []string
		cbErr      error
		wantReason string
	}{
		{name: "bare", msgs: []string{"PUSH_RELOAD_ALL"}, wantReason: "invalid push reload"},
		{name: "space_prefix", msgs: []string{"PUSH_RELOAD_ALL app test"}, wantReason: "invalid push reload"},
		{name: "truncated_continuation", msgs: []string{"PUSH_RELOAD_ALL,app test,push-continuation 2"}, wantReason: "invalid push reload"},
		{name: "bad_option", msgs: []string{"PUSH_RELOAD_ALL,dhcp-option DNS not-an-ip"}, wantReason: "invalid push reload"},
		{name: "callback_rejected", msgs: []string{"PUSH_RELOAD_ALL,app malformed"}, cbErr: errors.New("bad acl"), wantReason: "policy reload failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			defer cancel()
			var key [tlscrypt.StaticKeyLen]byte
			rand.Read(key[:])
			wrap, _ := tlscrypt.New(key, tlscrypt.DirectionNormal)
			clientTr, serverTr := transport.MemoryPair()
			cert, pool := genSelfSignedCert(t)
			trigger := make(chan struct{})
			serverDone := make(chan error, 1)
			go func() {
				conn, e := minimalServerHandshake(ctx, serverTr, wrap, cert, t)
				if e != nil {
					serverDone <- e
					return
				}
				defer conn.Close()
				select {
				case <-trigger:
				case <-ctx.Done():
					serverDone <- ctx.Err()
					return
				}
				for _, m := range tc.msgs {
					if e = control.WriteControlMessage(conn, m); e != nil {
						serverDone <- e
						return
					}
				}
				serverDone <- nil
			}()
			s, e := session.DialWithTransport(ctx, session.Config{
				Network:       "memory",
				RemoteAddr:    "memB",
				TLSConfig:     &tls.Config{ServerName: "localhost", RootCAs: pool},
				TLSCryptV1:    key[:],
				RestartOnPush: true,
				OnPushReload: func(proto.PushReply) error {
					return tc.cbErr
				},
			}, clientTr)
			if e != nil {
				t.Fatal(e)
			}
			defer s.Close()
			close(trigger)
			select {
			case <-s.Done():
				var re *session.RestartError
				if !errors.As(s.CloseErr(), &re) || re.Reason != tc.wantReason {
					t.Fatalf("got CloseErr=%v, want RestartError(%q)", s.CloseErr(), tc.wantReason)
				}
			case <-ctx.Done():
				t.Fatal("invalid PUSH_RELOAD_ALL left session active")
			}
			if e := <-serverDone; e != nil {
				t.Fatal(e)
			}
		})
	}
}
