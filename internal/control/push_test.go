// SPDX-License-Identifier: AGPL-3.0-or-later
package control

import (
	"strings"
	"testing"
)

func TestPushContinuation(t *testing.T) {
	input := "PUSH_REPLY,app test,route 192.0.2.0 255.255.255.0,push-continuation 2\x00PUSH_REPLY,cipher AES-128-GCM,ifconfig 192.0.2.2 255.255.255.0,push-continuation 1\x00"
	want := "PUSH_REPLY,app test,route 192.0.2.0 255.255.255.0,cipher AES-128-GCM,ifconfig 192.0.2.2 255.255.255.0"
	got, err := ReadPushReply(strings.NewReader(input))
	if err != nil || got != want {
		t.Fatalf("got %q, %v", got, err)
	}
	for _, s := range []string{
		"PUSH_REPLY,app test,push-continuation 2\x00",
		"PUSH_REPLY,push-continuation 1\x00",
		"PUSH_REPLY,push-continuation 3\x00",
		"PUSH_REPLY,push-continuation 2\x00PUSH_REPLY,cipher AES-128-GCM\x00",
		"PUSH_REPLY,push-continuation 2\x00INFO,test\x00",
	} {
		if _, err := ReadPushReply(strings.NewReader(s)); err == nil {
			t.Fatal("accepted incomplete or malformed bundle")
		}
	}
}

func TestReadPushReloadAll(t *testing.T) {
	first := "PUSH_RELOAD_ALL,dhcp-option DNS 8.8.8.8,app [addr:192.0.2.1/32][proto:tcp port:443],push-continuation 2"
	rest := "PUSH_RELOAD_ALL,dhcp-option DNS 8.8.4.4,app [domain:svc.test][proto:tcp port:443],push-continuation 1\x00"
	got, err := ReadPushReloadAll(first, strings.NewReader(rest))
	want := "PUSH_RELOAD_ALL,dhcp-option DNS 8.8.8.8,app [addr:192.0.2.1/32][proto:tcp port:443],dhcp-option DNS 8.8.4.4,app [domain:svc.test][proto:tcp port:443]"
	if err != nil || got != want {
		t.Fatalf("got %q, %v; want %q", got, err, want)
	}

	single, err := ReadPushReloadAll("PUSH_RELOAD_ALL,app [addr:192.0.2.2/32][proto:tcp port:443]", strings.NewReader(""))
	if err != nil || single != "PUSH_RELOAD_ALL,app [addr:192.0.2.2/32][proto:tcp port:443]" {
		t.Fatalf("single got %q, %v", single, err)
	}

	for _, tc := range []struct {
		first string
		rest  string
	}{
		{"PUSH_RELOAD_ALL", ""},
		{"PUSH_RELOAD_ALL app test", ""},
		{"PUSH_RELOAD_ALL,push-continuation 1", ""},
		{"PUSH_RELOAD_ALL,app test,push-continuation 2", ""},
		{"PUSH_RELOAD_ALL,app test,push-continuation 2", "PUSH_REPLY,app other,push-continuation 1\x00"},
		{"PUSH_RELOAD_ALL,app test,push-continuation 2", "AUTH_FAILED\x00"},
		{"PUSH_RELOAD_ALL,app test,push-continuation 2", "PUSH_RELOAD_ALL,app other\x00"},
	} {
		if _, err := ReadPushReloadAll(tc.first, strings.NewReader(tc.rest)); err == nil {
			t.Fatalf("accepted invalid PUSH_RELOAD_ALL: first=%q rest=%q", tc.first, tc.rest)
		}
	}
}
