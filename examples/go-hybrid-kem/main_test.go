package main

import (
	"bytes"
	"compress/gzip"
	"crypto/mlkem"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestHybridRoundTrip(t *testing.T) {
	rk, pub, err := GenerateReceiverKeys()
	if err != nil {
		t.Fatalf("GenerateReceiverKeys: %v", err)
	}
	if len(pub.X25519Pub) != 32 || len(pub.MLKEMPub) != 1184 {
		t.Fatalf("unexpected public sizes: x25519=%d mlkem=%d", len(pub.X25519Pub), len(pub.MLKEMPub))
	}

	msg, senderKey, err := Encapsulate(pub)
	if err != nil {
		t.Fatalf("Encapsulate: %v", err)
	}
	if len(msg.EphemeralX25519Pub) != 32 || len(msg.MLKEMCiphertext) != 1088 {
		t.Fatalf("unexpected ciphertext sizes: x25519=%d mlkem=%d", len(msg.EphemeralX25519Pub), len(msg.MLKEMCiphertext))
	}

	receiverKey, err := Decapsulate(rk, pub, msg)
	if err != nil {
		t.Fatalf("Decapsulate: %v", err)
	}
	if !bytes.Equal(senderKey, receiverKey) {
		t.Fatalf("sender and receiver session keys differ")
	}
}

func TestHybridTamperedCiphertextProducesDifferentKey(t *testing.T) {
	rk, pub, err := GenerateReceiverKeys()
	if err != nil {
		t.Fatalf("GenerateReceiverKeys: %v", err)
	}
	msg, senderKey, err := Encapsulate(pub)
	if err != nil {
		t.Fatalf("Encapsulate: %v", err)
	}

	// Flip one bit in the ML-KEM ciphertext; implicit rejection must yield a
	// completely different derived session key rather than leaking failure.
	tampered := EncapsulatedMessage{
		EphemeralX25519Pub: append([]byte(nil), msg.EphemeralX25519Pub...),
		MLKEMCiphertext:    append([]byte(nil), msg.MLKEMCiphertext...),
	}
	tampered.MLKEMCiphertext[0] ^= 0x01

	receiverKey, err := Decapsulate(rk, pub, tampered)
	if err != nil {
		t.Fatalf("Decapsulate on tampered ct returned error instead of implicit rejection: %v", err)
	}
	if bytes.Equal(senderKey, receiverKey) {
		t.Fatalf("tampered ciphertext unexpectedly derived the same session key")
	}
}

type acvpKeyGenFile struct {
	TestGroups []struct {
		ParameterSet string `json:"parameterSet"`
		Tests        []struct {
			TcID int    `json:"tcId"`
			D    string `json:"d"`
			Z    string `json:"z"`
			EK   string `json:"ek"`
		} `json:"tests"`
	} `json:"testGroups"`
}

func TestNISTACVPMLKEM768And1024Vectors(t *testing.T) {
	gzPath := filepath.Join("..", "..", "vectors", "acvp", "ML-KEM-keyGen-FIPS203.json.gz")
	f, err := os.Open(gzPath)
	if err != nil {
		t.Fatalf("open ACVP vectors: %v", err)
	}
	defer f.Close()
	gr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatalf("gzip reader: %v", err)
	}
	defer gr.Close()

	var doc acvpKeyGenFile
	if err := json.NewDecoder(gr).Decode(&doc); err != nil {
		t.Fatalf("decode ACVP JSON: %v", err)
	}

	checked := 0
	for _, tg := range doc.TestGroups {
		for _, tc := range tg.Tests {
			d, _ := hex.DecodeString(tc.D)
			z, _ := hex.DecodeString(tc.Z)
			wantEK, _ := hex.DecodeString(tc.EK)
			seed := append(append([]byte(nil), d...), z...)

			switch tg.ParameterSet {
			case "ML-KEM-768":
				dk, err := mlkem.NewDecapsulationKey768(seed)
				if err != nil {
					t.Fatalf("NewDecapsulationKey768 tc=%d: %v", tc.TcID, err)
				}
				if !bytes.Equal(dk.EncapsulationKey().Bytes(), wantEK) {
					t.Fatalf("ML-KEM-768 ek mismatch tc=%d", tc.TcID)
				}
				checked++
			case "ML-KEM-1024":
				dk, err := mlkem.NewDecapsulationKey1024(seed)
				if err != nil {
					t.Fatalf("NewDecapsulationKey1024 tc=%d: %v", tc.TcID, err)
				}
				if !bytes.Equal(dk.EncapsulationKey().Bytes(), wantEK) {
					t.Fatalf("ML-KEM-1024 ek mismatch tc=%d", tc.TcID)
				}
				checked++
			}
		}
	}
	if checked != 50 {
		t.Fatalf("expected 50 ACVP ML-KEM-768/1024 vectors, checked %d", checked)
	}
}
