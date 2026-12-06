package gen

import (
	"encoding/asn1"
	"fmt"
)

// pkcs8 is the outer PrivateKeyInfo.
type pkcs8 struct {
	Version    int
	Algo       pkixAlgo
	PrivateKey []byte
	Attrs      asn1.RawValue `asn1:"optional,tag:0"`
}

type pkixAlgo struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

// mldsaBoth is the "seed and expanded key" choice of RFC 9881. OpenSSL 3.5
// writes this form by default. Go reads the seed-only choice.
type mldsaBoth struct {
	Seed     []byte
	Expanded []byte
}

// ML-DSA-44, -65, -87: 2.16.840.1.101.3.4.3.17, .18, .19
func isMLDSAOID(oid asn1.ObjectIdentifier) bool {
	base := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3}
	if len(oid) != len(base)+1 || !oid[:len(base)].Equal(base) {
		return false
	}
	return oid[len(base)] >= 17 && oid[len(base)] <= 19
}

// mldsaSeedOnly rewrites an ML-DSA PKCS#8 key in the seed-and-expanded form
// into the seed-only form. Other keys are returned unchanged with ok=false.
func mldsaSeedOnly(der []byte) (out []byte, ok bool, err error) {
	var k pkcs8
	if rest, err := asn1.Unmarshal(der, &k); err != nil || len(rest) != 0 {
		return der, false, nil
	}
	if !isMLDSAOID(k.Algo.Algorithm) {
		return der, false, nil
	}
	var both mldsaBoth
	if rest, err := asn1.Unmarshal(k.PrivateKey, &both); err != nil || len(rest) != 0 {
		return der, false, nil
	}
	if len(both.Seed) != 32 {
		return nil, false, fmt.Errorf("ML-DSA seed is %d bytes, want 32", len(both.Seed))
	}
	seed, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, Bytes: both.Seed})
	if err != nil {
		return nil, false, err
	}
	k.PrivateKey = seed
	k.Attrs = asn1.RawValue{}
	out, err = asn1.Marshal(k)
	return out, err == nil, err
}
