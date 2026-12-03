package main

import (
	"bytes"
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
