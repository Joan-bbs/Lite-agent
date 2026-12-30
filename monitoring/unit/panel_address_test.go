package monitoring

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestPanelAddressPrivacy(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RequestURI() != "/api/public/client-ip" || r.Header.Get("Authorization") != "" {
			t.Error("unexpected request data")
		}
		w.Write([]byte("203.0.113.8"))
	}))
	defer s.Close()
	if ip, err := panelAddress(s.Client(), s.URL+"/?token=secret", true); err != nil || ip != "203.0.113.8" {
		t.Fatal(ip, err)
	}
	if ip, _ := panelAddress(s.Client(), s.URL, false); ip != "" {
		t.Fatal(ip)
	}
}
