package tls

import (
	"bytes"
	"ctls/profile"
	"ctls/profile/chrome"
	"io"
	"testing"
)

func TestChromiumRecordSizingAndFinalFlight(t *testing.T) {
	cert, roots := testCertificate(t)
	for _, mode := range []profile.FlightMode{profile.FlightCoalesced, profile.FlightSeparate} {
		clientWire, serverWire := testWire(t, false)
		capture := &writeCapture{Conn: clientWire}
		p := chrome.V133()
		p.RecordSizing.FinalFlight = mode
		client := Client(capture, &Config{ServerName: testServerName, RootCAs: roots, ClientProfile: p})
		server := Server(serverWire, &Config{Certificates: []Certificate{cert}, SessionTicketsDisabled: true})
		handshakePair(t, client, server)
		writes := capture.takeWrites()
		wantWrites := 2
		if mode == profile.FlightSeparate {
			wantWrites = 3
		}
		if len(writes) != wantWrites || len(wireRecords(t, writes)) != 3 {
			t.Fatalf("flight mode %d: %d writes, want %d writes and 3 records", mode, len(writes), wantWrites)
		}

		payload := bytes.Repeat([]byte("a"), 160*1024)
		done := make(chan error, 1)
		go func() {
			_, err := client.Write(payload)
			done <- err
		}()
		received := make([]byte, len(payload))
		if _, err := io.ReadFull(server, received); err != nil || !bytes.Equal(received, payload) {
			t.Fatalf("read split payload: %v", err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		records := wireRecords(t, capture.takeWrites())
		var sizes []int
		for _, record := range records {
			sizes = append(sizes, len(record)-recordHeaderLen-17)
		}
		if len(sizes) != 10 {
			t.Fatalf("application data used %d TLS records, want 10", len(sizes))
		}
		for i, size := range sizes {
			if size != maxPlaintext {
				t.Fatalf("record %d payload = %d, want BoringSSL limit %d", i, size, maxPlaintext)
			}
		}
	}
}

func TestChromeRecordSizingHasNoAdaptiveOrIdleState(t *testing.T) {
	policy := chrome.V133().RecordSizing
	s := recordSizer{records: 100, bytesSent: 1 << 20}
	for i := 0; i < 3; i++ {
		if got := s.next(policy); got != maxPlaintext {
			t.Fatalf("record %d payload = %d, want fixed BoringSSL maximum %d", i, got, maxPlaintext)
		}
	}
}

func TestRecordSizingBoostAndBounds(t *testing.T) {
	var s recordSizer
	p := profile.RecordSizingPolicy{
		InitialPayload: 1400, Step: 1400, MaxPayload: 1 << 30, RecordsPerStep: 2,
		BoostAfterBytes: 8000,
	}
	for i, want := range []int{1400, 1400, 2800, 2800, maxPlaintext} {
		if got := s.next(p); got != want {
			t.Fatalf("record %d size = %d, want %d", i, got, want)
		}
		s.bytesSent += int64(want)
	}
}

func TestKeyUpdate(t *testing.T) {
	cert, roots := testCertificate(t)
	clientWire, serverWire := testWire(t, false)
	client := Client(clientWire, &Config{ServerName: testServerName, RootCAs: roots, ClientProfile: chrome.V133()})
	server := Server(serverWire, &Config{Certificates: []Certificate{cert}, SessionTicketsDisabled: true})
	handshakePair(t, client, server)

	suite := cipherSuiteTLS13ByID(client.cipherSuite)
	wantClientTraffic := suite.nextTrafficSecret(client.out.trafficSecret)
	wantServerTraffic := suite.nextTrafficSecret(server.out.trafficSecret)
	serverSend, serverRead := make(chan error, 1), make(chan error, 1)
	go func() {
		if err := server.SendKeyUpdate(true); err != nil {
			serverSend <- err
			return
		}
		_, err := server.Write([]byte("after update"))
		serverSend <- err
	}()
	go func() { serverRead <- expectPayload(server, "after reply") }()
	if err := expectPayload(client, "after update"); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write([]byte("after reply")); err != nil {
		t.Fatal(err)
	}
	if err := <-serverSend; err != nil {
		t.Fatal(err)
	}
	if err := <-serverRead; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(client.out.trafficSecret, wantClientTraffic) ||
		!bytes.Equal(server.in.trafficSecret, wantClientTraffic) ||
		!bytes.Equal(client.in.trafficSecret, wantServerTraffic) ||
		!bytes.Equal(server.out.trafficSecret, wantServerTraffic) {
		t.Fatal("each direction must rotate exactly once and match the peer")
	}
}
