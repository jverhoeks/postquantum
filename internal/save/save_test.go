package save

import (
	"strings"
	"testing"
	"time"

	"github.com/jverhoeks/postquantum/internal/model"
)

func TestRefusesPrivateKey(t *testing.T) {
	run := &model.Run{Command: "probe", Time: time.Now().UTC(), Summary: map[string]int{}}
	run.Certificates = []model.CertRecord{{PEM: "-----BEGIN PRIVATE KEY-----\nMII\n-----END PRIVATE KEY-----\n"}}
	if _, err := Write(run, t.TempDir(), false); err == nil {
		t.Fatal("private key was saved")
	}
}

func TestWritesIndexWithoutSecrets(t *testing.T) {
	dir := t.TempDir()
	run := &model.Run{
		Tool: "pqcheck", Command: "probe", Time: time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC),
		Certificates: []model.CertRecord{{PEM: "-----BEGIN CERTIFICATE-----\nMII\n-----END CERTIFICATE-----\n", SHA256: "aa"}},
		Summary:      map[string]int{"scores": 1},
	}
	path, err := Write(run, dir, false)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(path, "probe.json") {
		t.Fatalf("path %s", path)
	}
	if _, err := Write(run, dir, true); err != nil {
		t.Fatal(err)
	}
}
