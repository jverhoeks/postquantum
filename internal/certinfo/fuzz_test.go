package certinfo

import (
	"testing"
	"time"
)

func FuzzParsePEM(f *testing.F) {
	f.Add([]byte("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"))
	f.Add([]byte("-----BEGIN CERTIFICATE-----\n"))
	f.Add([]byte{0x30, 0x82, 0x01, 0x00})
	f.Fuzz(func(t *testing.T, data []byte) {
		certs, err := ParsePEM(data)
		if err != nil {
			return
		}
		for i, c := range certs {
			_ = From(c, "fuzz", "leaf", i, time.Now())
			_ = HostForVerify(c)
		}
	})
}
