// Command test-vector-verification checks the test vectors in this repository against an
// implementation of the hybrid KEMs that uses only the Go standard library.  It shares no code
// with the Rust reference implementation that generates the vectors.
package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/sha3"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
)

// group is a nominal group.  crypto/ecdh combines Exp and ElementToSharedSecret, and returns an
// error for invalid NIST curve points and for all-zero X25519 outputs.
type group struct {
	curve                 ecdh.Curve
	nSeed, nScalar, nElem int
	mask                  byte // RandomScalar bitmask for the first byte of each candidate
}

var (
	p256   = group{ecdh.P256(), 128, 32, 65, 0xff}
	p384   = group{ecdh.P384(), 48, 48, 97, 0xff}
	p521   = group{ecdh.P521(), 66, 66, 133, 0x01}
	x25519 = group{ecdh.X25519(), 32, 32, 32, 0xff}
)

// randomScalar masks the first byte of each candidate, then relies on NewPrivateKey failing
// exactly when a NIST curve scalar is zero or at least the group order.  It accepts any 32-byte
// string for X25519.
func (g group) randomScalar(seed []byte) (*ecdh.PrivateKey, error) {
	if len(seed) != g.nSeed {
		return nil, errors.New("wrong seed length")
	}
	for ; len(seed) >= g.nScalar; seed = seed[g.nScalar:] {
		candidate := bytes.Clone(seed[:g.nScalar])
		candidate[0] &= g.mask
		if sk, err := g.curve.NewPrivateKey(candidate); err == nil {
			return sk, nil
		}
	}
	return nil, errors.New("rejection sampling failed")
}

func (g group) dh(sk *ecdh.PrivateKey, element []byte) ([]byte, error) {
	pk, err := g.curve.NewPublicKey(element)
	if err != nil {
		return nil, err
	}
	return sk.ECDH(pk)
}

// pqKEM is ML-KEM, with 64-byte seeds as decapsulation keys
type pqKEM struct {
	nEk, nCt     int
	publicKey    func(dk []byte) ([]byte, error)
	encapsDerand func(ek, randomness []byte) (ss, ct []byte, err error)
	decaps       func(dk, ct []byte) ([]byte, error)
}

var mlkem768 = pqKEM{
	nEk: 1184, nCt: 1088,
	publicKey: func(dk []byte) ([]byte, error) {
		k, err := mlkem.NewDecapsulationKey768(dk)
		if err != nil {
			return nil, err
		}
		return k.EncapsulationKey().Bytes(), nil
	},
	encapsDerand: func(ek, randomness []byte) ([]byte, []byte, error) {
		k, err := mlkem.NewEncapsulationKey768(ek)
		if err != nil {
			return nil, nil, err
		}
		return mlkemtest.Encapsulate768(k, randomness)
	},
	decaps: func(dk, ct []byte) ([]byte, error) {
		k, err := mlkem.NewDecapsulationKey768(dk)
		if err != nil {
			return nil, err
		}
		return k.Decapsulate(ct)
	},
}

var mlkem1024 = pqKEM{
	nEk: 1568, nCt: 1568,
	publicKey: func(dk []byte) ([]byte, error) {
		k, err := mlkem.NewDecapsulationKey1024(dk)
		if err != nil {
			return nil, err
		}
		return k.EncapsulationKey().Bytes(), nil
	},
	encapsDerand: func(ek, randomness []byte) ([]byte, []byte, error) {
		k, err := mlkem.NewEncapsulationKey1024(ek)
		if err != nil {
			return nil, nil, err
		}
		return mlkemtest.Encapsulate1024(k, randomness)
	},
	decaps: func(dk, ct []byte) ([]byte, error) {
		k, err := mlkem.NewDecapsulationKey1024(dk)
		if err != nil {
			return nil, err
		}
		return k.Decapsulate(ct)
	},
}

// hybridKEM is an instance of the CG framework with SHAKE256 as the PRG and SHA3-256 as the KDF
type hybridKEM struct {
	pq    pqKEM
	t     group
	label string
}

var kems = map[string]hybridKEM{
	"mlkem768_p256":   {mlkem768, p256, "MLKEM768-P256"},
	"mlkem768_x25519": {mlkem768, x25519, `\.//^\`},
	"mlkem1024_p384":  {mlkem1024, p384, "MLKEM1024-P384"},
	"mlkem1024_p521":  {mlkem1024, p521, "MLKEM1024-P521"},
}

type keyPair struct {
	dkPQ []byte
	dkT  *ecdh.PrivateKey
	ek   []byte
}

func split(b []byte, m, n int) ([]byte, []byte, error) {
	if len(b) != m+n {
		return nil, nil, errors.New("wrong length")
	}
	return b[:m], b[m:], nil
}

func (h hybridKEM) deriveKeyPair(seed []byte) (*keyPair, error) {
	if len(seed) != 32 {
		return nil, errors.New("wrong seed length")
	}
	expanded := sha3.SumSHAKE256(seed, 64+h.t.nSeed)
	dkPQ, seedT := expanded[:64], expanded[64:]
	ekPQ, err := h.pq.publicKey(dkPQ)
	if err != nil {
		return nil, err
	}
	dkT, err := h.t.randomScalar(seedT)
	if err != nil {
		return nil, err
	}
	return &keyPair{dkPQ, dkT, append(ekPQ, dkT.PublicKey().Bytes()...)}, nil
}

func (h hybridKEM) combine(ssPQ, ssT, ctT, ekT []byte) []byte {
	ss := sha3.Sum256(bytes.Join([][]byte{ssPQ, ssT, ctT, ekT, []byte(h.label)}, nil))
	return ss[:]
}

func (h hybridKEM) encapsDerand(ek, randomness []byte) (ss, ct []byte, err error) {
	ekPQ, ekT, err := split(ek, h.pq.nEk, h.t.nElem)
	if err != nil {
		return nil, nil, err
	}
	randomnessPQ, randomnessT, err := split(randomness, 32, h.t.nSeed)
	if err != nil {
		return nil, nil, err
	}
	ssPQ, ctPQ, err := h.pq.encapsDerand(ekPQ, randomnessPQ)
	if err != nil {
		return nil, nil, fmt.Errorf("PQ: %w", err)
	}
	skE, err := h.t.randomScalar(randomnessT)
	if err != nil {
		return nil, nil, fmt.Errorf("T: %w", err)
	}
	ssT, err := h.t.dh(skE, ekT)
	if err != nil {
		return nil, nil, fmt.Errorf("T: %w", err)
	}
	ctT := skE.PublicKey().Bytes()
	return h.combine(ssPQ, ssT, ctT, ekT), append(ctPQ, ctT...), nil
}

func (h hybridKEM) decaps(dk, ct []byte) ([]byte, error) {
	ctPQ, ctT, err := split(ct, h.pq.nCt, h.t.nElem)
	if err != nil {
		return nil, err
	}
	kp, err := h.deriveKeyPair(dk)
	if err != nil {
		return nil, err
	}
	ssPQ, err := h.pq.decaps(kp.dkPQ, ctPQ)
	if err != nil {
		return nil, fmt.Errorf("PQ: %w", err)
	}
	ssT, err := h.t.dh(kp.dkT, ctT)
	if err != nil {
		return nil, fmt.Errorf("T: %w", err)
	}
	return h.combine(ssPQ, ssT, ctT, kp.dkT.PublicKey().Bytes()), nil
}

type hexBytes []byte

func (h *hexBytes) UnmarshalText(text []byte) (err error) {
	*h, err = hex.DecodeString(string(text))
	return err
}

type testVector struct {
	Seed               hexBytes `json:"seed"`
	Randomness         hexBytes `json:"randomness"`
	EncapsulationKey   hexBytes `json:"encapsulation_key"`
	DecapsulationKey   hexBytes `json:"decapsulation_key"`
	DecapsulationKeyPQ hexBytes `json:"decapsulation_key_pq"`
	DecapsulationKeyT  hexBytes `json:"decapsulation_key_t"`
	Ciphertext         hexBytes `json:"ciphertext"`
	SharedSecret       hexBytes `json:"shared_secret"`
}

func (v testVector) verify(h hybridKEM) error {
	kp, err := h.deriveKeyPair(v.Seed)
	if err != nil {
		return err
	}
	ssE, ct, err := h.encapsDerand(v.EncapsulationKey, v.Randomness)
	if err != nil {
		return err
	}
	ssD, err := h.decaps(v.DecapsulationKey, v.Ciphertext)
	if err != nil {
		return err
	}
	for _, c := range []struct {
		name      string
		got, want []byte
	}{
		{"decapsulation_key", v.Seed, v.DecapsulationKey},
		{"decapsulation_key_pq", kp.dkPQ, v.DecapsulationKeyPQ},
		{"decapsulation_key_t", kp.dkT.Bytes(), v.DecapsulationKeyT},
		{"encapsulation_key", kp.ek, v.EncapsulationKey},
		{"ciphertext", ct, v.Ciphertext},
		{"shared_secret (Encaps)", ssE, v.SharedSecret},
		{"shared_secret (Decaps)", ssD, v.SharedSecret},
	} {
		if !bytes.Equal(c.got, c.want) {
			return fmt.Errorf("%s: got %x, want %x", c.name, c.got, c.want)
		}
	}
	return nil
}

type negativeTestVector struct {
	Description      string   `json:"description"`
	Operation        string   `json:"operation"`
	EncapsulationKey hexBytes `json:"encapsulation_key"`
	Randomness       hexBytes `json:"randomness"`
	DecapsulationKey hexBytes `json:"decapsulation_key"`
	Ciphertext       hexBytes `json:"ciphertext"`
}

func (v negativeTestVector) verify(h hybridKEM) error {
	var err error
	switch v.Operation {
	case "encaps":
		_, _, err = h.encapsDerand(v.EncapsulationKey, v.Randomness)
	case "decaps":
		_, err = h.decaps(v.DecapsulationKey, v.Ciphertext)
	default:
		return fmt.Errorf("unknown operation %q", v.Operation)
	}
	if err == nil {
		return fmt.Errorf("%s (%s): succeeded, but an error was expected", v.Operation, v.Description)
	}
	fmt.Printf("  %s, %s: %v\n", v.Operation, v.Description, err)
	return nil
}

func verifyFile[V interface{ verify(hybridKEM) error }](path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var vectors map[string][]V
	if err := json.Unmarshal(data, &vectors); err != nil {
		return err
	}
	for name, h := range kems {
		if len(vectors[name]) == 0 {
			return fmt.Errorf("%s: no vectors for %s", path, name)
		}
		for i, v := range vectors[name] {
			if err := v.verify(h); err != nil {
				return fmt.Errorf("%s: %s #%d: %w", path, name, i, err)
			}
		}
		fmt.Printf("%s: %d vectors OK\n", name, len(vectors[name]))
	}
	if len(vectors) != len(kems) {
		return fmt.Errorf("%s: contains vectors for unknown KEMs", path)
	}
	return nil
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintf(os.Stderr, "Usage: %s <test-vectors.json> <negative-test-vectors.json>\n", os.Args[0])
		os.Exit(2)
	}
	err := errors.Join(
		verifyFile[testVector](os.Args[1]),
		verifyFile[negativeTestVector](os.Args[2]),
	)
	if err != nil {
		fmt.Fprintln(os.Stderr, "FAILED:", err)
		os.Exit(1)
	}
}
