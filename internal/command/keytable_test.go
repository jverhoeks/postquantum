package command

import (
	"strings"
	"testing"

	"github.com/jverhoeks/postquantum/internal/model"
)

func TestKeyTable(t *testing.T) {
	keys := []model.SSHKey{
		{Path: "/k/id_ed25519.pub", Type: "ssh-ed25519", Bits: 256, Fingerprint: "SHA256:EDEDEDEDEDEDEDED", Source: "file",
			Score: model.Score{Family: "elliptic", Points: 70, Where: "~/.ssh/id_ed25519.pub"}},
		{Path: "/k/old.pub", Type: "ssh-rsa", Bits: 2048, Fingerprint: "SHA256:RSARSARSARSARSA", Source: "file",
			Score: model.Score{Family: "rsa", Points: 50, Where: "~/.ssh/old.pub"}},
		{Path: "/k/pq.pub", Type: "ssh-mldsa44-ed25519", Fingerprint: "SHA256:PQPQPQPQPQPQ", Source: "file",
			Score: model.Score{Family: "pq-hybrid", Points: 95, Where: "~/.ssh/pq.pub"}},
		{Path: "/sock", Type: "ssh-ed25519", Bits: 256, Fingerprint: "SHA256:EDEDEDEDEDEDEDED", Source: "agent Secretive", Comment: "laptop",
			Score: model.Score{Family: "elliptic", Points: 70}},
		{Path: "/sock", Type: "ecdsa-sha2-nistp256", Bits: 256, Fingerprint: "SHA256:SESESESESESE", Source: "agent Secretive", Comment: "",
			Score: model.Score{Family: "elliptic", Points: 70}},
	}
	tab, ok := keyTable(keys)
	if !ok {
		t.Fatal("no table")
	}
	if strings.Join(tab.Columns, ",") != "ID,Name,Key,Path" {
		t.Fatalf("columns %v", tab.Columns)
	}
	if len(tab.Rows) != 3 {
		t.Fatalf("rows %v", tab.Rows)
	}
	if tab.Rows[0][1] != "old" || tab.Rows[0][2] != "rsa 2048" || tab.Rows[0][0] != "RSARSARSAR" {
		t.Fatalf("worst first: %v", tab.Rows[0])
	}
	var merged bool
	for _, r := range tab.Rows {
		if strings.Contains(r[3], "pq.pub") {
			t.Fatal("post-quantum key listed")
		}
		if r[3] == "~/.ssh/id_ed25519.pub, agent Secretive" && r[1] == "id_ed25519" && r[2] == "ed25519" {
			merged = true
		}
		if r[2] == "nistp256" && r[1] != "-" {
			t.Fatalf("agent key with no comment: %v", r)
		}
	}
	if !merged {
		t.Fatalf("file and agent copies not merged: %v", tab.Rows)
	}
	if _, ok := keyTable(keys[2:3]); ok {
		t.Fatal("table for only post-quantum keys")
	}
}
