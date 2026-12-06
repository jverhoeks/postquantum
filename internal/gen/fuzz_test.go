package gen

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"testing"
)

// When mldsaSeedOnly says it rewrote a key, Go must be able to load it.
func FuzzMLDSASeedOnly(f *testing.F) {
	seed := make([]byte, 32)
	_, _ = rand.Read(seed)
	both, _ := asn1.Marshal(mldsaBoth{Seed: seed, Expanded: make([]byte, 64)})
	for _, oid := range []asn1.ObjectIdentifier{{2, 16, 840, 1, 101, 3, 4, 3, 17}, {2, 16, 840, 1, 101, 3, 4, 3, 18}, {1, 2, 3}} {
		der, _ := asn1.Marshal(pkcs8{Algo: pkixAlgo{Algorithm: oid}, PrivateKey: both})
		f.Add(der)
	}
	if k, err := mldsa.GenerateKey(mldsa.MLDSA65()); err == nil {
		if der, err := x509.MarshalPKCS8PrivateKey(k); err == nil {
			f.Add(der)
		}
	}
	f.Add([]byte{0x30, 0x03, 0x02, 0x01, 0x00})
	f.Fuzz(func(t *testing.T, der []byte) {
		out, ok, err := mldsaSeedOnly(der)
		if !ok {
			return
		}
		if err != nil {
			t.Fatalf("ok with error %v", err)
		}
		if _, err := x509.ParsePKCS8PrivateKey(out); err != nil {
			t.Fatalf("rewritten key does not parse: %v", err)
		}
	})
}
