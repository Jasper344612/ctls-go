package h2

import (
	"bytes"
	"testing"
	"time"

	"ctls/profile"

	"golang.org/x/net/http2"
)

func TestSmallWindowUpdateAfterBufferingInterval(t *testing.T) {
	c := &ClientConn{
		profile: &profile.H2ClientProfile{
			FlowControl: profile.H2FlowControlPolicy{SmallUpdateInterval: 5 * time.Second},
		},
		changed: make(chan struct{}),
	}
	recv := newReceiveWindow(initialWindow)
	recv.available -= 2
	c.consumeLocked(&recv, 0, 1)
	if len(c.control) != 0 || recv.consumed != 1 {
		t.Fatal("a small update was sent before the buffering interval")
	}
	recv.last = time.Now().Add(-5 * time.Second)
	c.consumeLocked(&recv, 0, 1)
	if len(c.control) != 1 || recv.consumed != 0 || recv.available != initialWindow {
		t.Fatal("slow consumption did not return accumulated credit")
	}
	var raw bytes.Buffer
	if err := c.control[0](http2.NewFramer(&raw, nil)); err != nil {
		t.Fatal(err)
	}
	frame, err := http2.NewFramer(nil, &raw).ReadFrame()
	if update, ok := frame.(*http2.WindowUpdateFrame); err != nil || !ok || update.StreamID != 0 || update.Increment != 2 {
		t.Fatalf("slow update = %+v, err = %v", frame, err)
	}
}
