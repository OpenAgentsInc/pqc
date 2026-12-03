// Zero-dependency Hybrid X25519 + ML-KEM-768 Key Encapsulation example
// using Go's standard library (Go 1.24+): crypto/ecdh, crypto/mlkem, crypto/hkdf.
//
// Combines both shared secrets with domain separation and transcript binding
// (both public keys and ciphertexts) so an attacker must break BOTH X25519
// and ML-KEM-768 to recover the derived 32-byte session key.
package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
)

const hybridDomain = "openagents-pqc-hybrid-x25519-mlkem768-v1"

type ReceiverKeys struct {
	X25519 *ecdh.PrivateKey
	MLKEM  *mlkem.DecapsulationKey768
}

type PublicBundle struct {
	X25519Pub []byte // 32 bytes
	MLKEMPub  []byte // 1,184 bytes
}

type EncapsulatedMessage struct {
	EphemeralX25519Pub []byte // 32 bytes
	MLKEMCiphertext    []byte // 1,088 bytes
}

func GenerateReceiverKeys() (*ReceiverKeys, PublicBundle, error) {
	xKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, PublicBundle{}, fmt.Errorf("x25519 keygen: %w", err)
	}
	pqKey, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, PublicBundle{}, fmt.Errorf("ml-kem-768 keygen: %w", err)
	}
	pub := PublicBundle{
		X25519Pub: xKey.PublicKey().Bytes(),
		MLKEMPub:  pqKey.EncapsulationKey().Bytes(),
	}
	return &ReceiverKeys{X25519: xKey, MLKEM: pqKey}, pub, nil
}

// combineSecrets binds both shared secrets and the full public key/ciphertext
// transcript into a 32-byte key via HKDF-SHA256.
func combineSecrets(xSS, pqSS []byte, pub PublicBundle, msg EncapsulatedMessage) ([]byte, error) {
	ikm := make([]byte, 0, len(pqSS)+len(xSS))
	ikm = append(ikm, pqSS...)
	ikm = append(ikm, xSS...)

	info := make([]byte, 0, len(hybridDomain)+len(pub.X25519Pub)+len(pub.MLKEMPub)+len(msg.EphemeralX25519Pub)+len(msg.MLKEMCiphertext))
	info = append(info, hybridDomain...)
	info = append(info, pub.X25519Pub...)
	info = append(info, pub.MLKEMPub...)
	info = append(info, msg.EphemeralX25519Pub...)
	info = append(info, msg.MLKEMCiphertext...)

	return hkdf.Key(sha256.New, ikm, nil, string(info), 32)
}

func Encapsulate(pub PublicBundle) (EncapsulatedMessage, []byte, error) {
	peerX, err := ecdh.X25519().NewPublicKey(pub.X25519Pub)
	if err != nil {
		return EncapsulatedMessage{}, nil, fmt.Errorf("parse x25519 pub: %w", err)
	}
	ek, err := mlkem.NewEncapsulationKey768(pub.MLKEMPub)
	if err != nil {
		return EncapsulatedMessage{}, nil, fmt.Errorf("parse ml-kem-768 pub: %w", err)
	}

	ephX, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return EncapsulatedMessage{}, nil, fmt.Errorf("ephemeral x25519 keygen: %w", err)
	}
	xSS, err := ephX.ECDH(peerX)
	if err != nil {
		return EncapsulatedMessage{}, nil, fmt.Errorf("x25519 ecdh: %w", err)
	}

	pqSS, ct := ek.Encapsulate()
	msg := EncapsulatedMessage{
		EphemeralX25519Pub: ephX.PublicKey().Bytes(),
		MLKEMCiphertext:    ct,
	}

	sessionKey, err := combineSecrets(xSS, pqSS, pub, msg)
	if err != nil {
		return EncapsulatedMessage{}, nil, fmt.Errorf("hkdf combine: %w", err)
	}
	return msg, sessionKey, nil
}

func Decapsulate(rk *ReceiverKeys, pub PublicBundle, msg EncapsulatedMessage) ([]byte, error) {
	ephX, err := ecdh.X25519().NewPublicKey(msg.EphemeralX25519Pub)
	if err != nil {
		return nil, fmt.Errorf("parse ephemeral x25519 pub: %w", err)
	}
	xSS, err := rk.X25519.ECDH(ephX)
	if err != nil {
		return nil, fmt.Errorf("x25519 ecdh: %w", err)
	}
	pqSS, err := rk.MLKEM.Decapsulate(msg.MLKEMCiphertext)
	if err != nil {
		return nil, fmt.Errorf("ml-kem-768 decap: %w", err)
	}
	return combineSecrets(xSS, pqSS, pub, msg)
}

func main() {
	rk, pub, err := GenerateReceiverKeys()
	if err != nil {
		log.Fatal(err)
	}

	msg, senderKey, err := Encapsulate(pub)
	if err != nil {
		log.Fatal(err)
	}

	receiverKey, err := Decapsulate(rk, pub, msg)
	if err != nil {
		log.Fatal(err)
	}

	if !bytes.Equal(senderKey, receiverKey) {
		log.Fatal("derived hybrid session keys did not match")
	}

	fmt.Printf("Hybrid X25519 + ML-KEM-768 OK\n")
	fmt.Printf("  Public bundle: %d B (X25519 %d B + ML-KEM-768 %d B)\n",
		len(pub.X25519Pub)+len(pub.MLKEMPub), len(pub.X25519Pub), len(pub.MLKEMPub))
	fmt.Printf("  Ciphertext:    %d B (X25519 %d B + ML-KEM-768 %d B)\n",
		len(msg.EphemeralX25519Pub)+len(msg.MLKEMCiphertext), len(msg.EphemeralX25519Pub), len(msg.MLKEMCiphertext))
	fmt.Printf("  Session key:   %s (32 B)\n", hex.EncodeToString(senderKey))
}
