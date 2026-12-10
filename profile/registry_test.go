package profile_test

import (
	"ctls/profile"
	"ctls/profile/chrome"
	"ctls/profile/nginx"
	"fmt"
	"reflect"
	"slices"
	"sync"
	"testing"
)

func TestRegistryCloneIsolation(t *testing.T) {
	var registry profile.Registry
	original := profile.Profile{ID: chrome.V133ID, Client: chrome.V133(), Server: nginx.V131OpenSSL35(), H2Client: chrome.H2V133()}
	if err := registry.Register(original); err != nil {
		t.Fatal(err)
	}
	if err := registry.Register(original); err == nil {
		t.Fatal("duplicate registration succeeded")
	}
	for _, invalid := range []profile.Profile{{ID: "chrome//133", Client: original.Client}, {ID: "chrome/133"}} {
		if err := registry.Register(invalid); err == nil {
			t.Fatalf("registered invalid profile %+v", invalid)
		}
	}

	update := func(p profile.Profile) {
		p.Client.CipherSuites[0] = 0
		p.Client.ALPN[0] = "test"
		p.Client.ECHGREASE.PayloadSizes[0] = 0
		p.Client.ALPS.Protocols[0] = "test"
		p.Client.ExtensionOrder.Order[0] = 123
		p.Client.Alerts[profile.CertificateRejected] = 120
		p.Client.Close.ByAlert[46] = profile.CloseRST
		p.Server.PSKModes[0] = 0
		p.Server.Close.ByAlert[20] = profile.CloseNotify
		p.H2Client.InitialSettings[0].Value = 0
		p.H2Client.PseudoHeaderOrder[0] = ":path"
		p.H2Client.DefaultHeaders[0].Value = "changed"
		p.H2Client.LiteralHeaders[0] = ":scheme"
		p.H2Client.RequestPriority.Weight = 42
		p.H2Client.Errors.InvalidSettings[5] = profile.H2CloseNotify
	}
	update(original)
	copy, ok := registry.Get(chrome.V133ID)
	if !ok {
		t.Fatal("profile is missing")
	}
	update(copy.Clone())

	wantClient, wantServer := chrome.V133(), nginx.V131OpenSSL35()
	wantH2 := chrome.H2V133()
	for _, p := range []profile.Profile{copy, mustGet(t, &registry, chrome.V133ID)} {
		if p.Client.CipherSuites[0] != wantClient.CipherSuites[0] ||
			p.Client.ALPN[0] != wantClient.ALPN[0] ||
			p.Client.ECHGREASE.PayloadSizes[0] != wantClient.ECHGREASE.PayloadSizes[0] ||
			p.Client.ALPS.Protocols[0] != wantClient.ALPS.Protocols[0] ||
			p.Client.ExtensionOrder.Order[0] != wantClient.ExtensionOrder.Order[0] ||
			p.Client.Alerts[profile.CertificateRejected] != profile.AlertCertificateUnknown ||
			p.Client.Close.ByAlert[46] != profile.CloseFIN ||
			p.Server.PSKModes[0] != wantServer.PSKModes[0] ||
			p.Server.Close.ByAlert[20] != profile.CloseFIN || !reflect.DeepEqual(p.H2Client, wantH2) {
			t.Fatal("a clone mutated the registered profile")
		}
	}
	update(copy)
	if mustGet(t, &registry, chrome.V133ID).Client.ALPN[0] != "h2" {
		t.Fatal("Get returned mutable registry state")
	}

	if _, ok := registry.Get("chrome/158"); ok {
		t.Fatal("unregistered profile was found")
	}
	for _, id := range []string{chrome.V133ID, nginx.V131OpenSSL35ID} {
		if _, ok := profile.Get(id); !ok {
			t.Fatalf("built-in %q was not registered by its family", id)
		}
	}
}

func TestChrome158RegistrationAndClone(t *testing.T) {
	p, ok := profile.Get("chrome/158")
	if !ok || p.ID != chrome.V158ID || p.Client == nil || p.H2Client == nil || p.HTTP1Client == nil || len(p.HTTP1Client.HeaderOrder) == 0 {
		t.Fatal("chrome/158 is missing its TLS, HTTP/2, or HTTP/1.1 profile")
	}
	if !slices.Contains(profile.List(), chrome.V158ID) {
		t.Fatal("chrome/158 is missing from List")
	}
	update := func(p profile.Profile) {
		p.Client.GREASE.SignatureScheme = false
		p.Client.SignatureSchemes[0] = 0
		p.Client.RawExtensions[0].Data[0] ^= 0xff
		p.H2Client.DefaultHeaders[0].Value = "changed"
		p.H2Client.InitialSettings[0].Value = 0
		p.HTTP1Client.HeaderOrder[0] = "changed"
	}
	want := profile.Profile{ID: chrome.V158ID, Client: chrome.V158(), H2Client: chrome.H2V158()}.Clone()
	want.HTTP1Client = &profile.HTTP1ClientProfile{HeaderOrder: slices.Clone(p.HTTP1Client.HeaderOrder)}
	update(p.Clone())
	if !reflect.DeepEqual(p, want) {
		t.Fatal("Clone returned shared profile data")
	}
	update(p)
	again, ok := profile.Get(chrome.V158ID)
	if !ok || !reflect.DeepEqual(again, want) {
		t.Fatal("Get returned shared registry data")
	}
}

func mustGet(t *testing.T, r *profile.Registry, id string) profile.Profile {
	t.Helper()
	p, ok := r.Get(id)
	if !ok {
		t.Fatalf("profile %s is missing", id)
	}
	return p
}

func TestRegistryConcurrentUse(t *testing.T) {
	var registry profile.Registry
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Go(func() {
			p := profile.Profile{ID: fmt.Sprintf("test/%02d", i), Client: chrome.V133()}
			if err := registry.Register(p); err != nil {
				t.Error(err)
			}
			if _, ok := registry.Get(p.ID); !ok {
				t.Errorf("registered profile %q was not found", p.ID)
			}
			if !slices.IsSorted(registry.List()) {
				t.Error("List returned unsorted IDs")
			}
		})
	}
	wg.Wait()
	if got := len(registry.List()); got != 32 {
		t.Fatalf("List contains %d profiles, want 32", got)
	}
}

func TestNginxServerFamily(t *testing.T) {
	stable, ok := profile.Get(nginx.V130OpenSSL35ID)
	if !ok || stable.Server == nil || stable.H2Server == nil || stable.HTTP1Server == nil {
		t.Fatal("stable profile is missing a server component")
	}
	mainline, ok := profile.Get(nginx.V131OpenSSL35ID)
	if !ok || !reflect.DeepEqual(stable.Server, mainline.Server) || !reflect.DeepEqual(stable.H2Server, mainline.H2Server) {
		t.Fatal("Nginx family does not share the TLS and HTTP/2 baseline")
	}
	copy := stable.Clone()
	copy.Server.PreferredTLS12Ciphers[0] = 0
	copy.Server.TLS13CipherSuites[0] = 0
	copy.Server.Alerts[profile.BadCiphertext] = 47
	copy.Server.Close.ByAlert[20] = profile.CloseNotify
	copy.H2Server.InitialSettings[0].Value = 0
	copy.HTTP1Server.HeaderOrder[0] = "Custom"
	delete(copy.HTTP1Server.ErrorPages, 497)
	fresh, _ := profile.Get(nginx.V130OpenSSL35ID)
	if !reflect.DeepEqual(stable, fresh) || reflect.DeepEqual(copy, fresh) {
		t.Fatal("mutating a clone affected the profile")
	}
	stable.HTTP1Server.HeaderOrder[0] = "Again"
	again, _ := profile.Get(nginx.V130OpenSSL35ID)
	if !reflect.DeepEqual(again, fresh) || mainline.HTTP1Server.ServerHeader != "nginx/1.31.10" ||
		fresh.HTTP1Server.ServerHeader != "nginx/1.30.9" {
		t.Fatal("wrong or aliased HTTP server profile")
	}
}
