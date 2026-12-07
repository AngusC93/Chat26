package muc

import (
	"testing"
	"time"
)

func TestRoomPasswordLimit(t *testing.T) {
	r := &Room{cfg: Config{Password: "s3cret"}}
	now := time.Now()
	if !r.checkPassword("a@x", "s3cret", now) {
		t.Fatal("right password refused")
	}
	for range maxPasswordFails {
		if r.checkPassword("a@x", "guess", now) {
			t.Fatal("wrong password accepted")
		}
	}
	if r.checkPassword("a@x", "s3cret", now) {
		t.Fatal("right password accepted after too many failures")
	}
	if !r.checkPassword("b@x", "s3cret", now) {
		t.Fatal("another user is locked out")
	}
	if !r.checkPassword("a@x", "s3cret", now.Add(pwWindow)) {
		t.Fatal("still locked after the window")
	}
}
