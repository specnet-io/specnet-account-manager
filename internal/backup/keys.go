package backup

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"time"
)

// KeyBits is the size of backup RSA keys (a var so tests can use smaller ones).
var KeyBits = 4096

// KeyPair is a backup key pair in memory.
type KeyPair struct {
	ID      string // KeyID of the public key
	Private *rsa.PrivateKey
}

// GenerateKey makes a new RSA key pair.
func GenerateKey() (*KeyPair, error) {
	k, err := rsa.GenerateKey(rand.Reader, KeyBits)
	if err != nil {
		return nil, err
	}
	id, err := PublicKeyID(&k.PublicKey)
	if err != nil {
		return nil, err
	}
	return &KeyPair{ID: id, Private: k}, nil
}

// PublicKeyID is the SHA-256 of the public key's DER (SubjectPublicKeyInfo), in hex: the key pair's id.
func PublicKeyID(pub *rsa.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:]), nil
}

// ShortID is the first 16 hex characters of an id, for names and messages.
func ShortID(id string) string {
	if len(id) > 16 {
		return id[:16]
	}
	return id
}

// PublicPEM encodes the public key as a "PUBLIC KEY" PEM block.
func (k *KeyPair) PublicPEM() string {
	der, _ := x509.MarshalPKIXPublicKey(&k.Private.PublicKey)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

// PrivatePEM encodes the private key as an unencrypted PKCS#8 "PRIVATE KEY" PEM block.
func (k *KeyPair) PrivatePEM() string {
	der, _ := x509.MarshalPKCS8PrivateKey(k.Private)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

// KeyFileName names an exported key: sam-backup-key-<created>-<short id>.{pub,key}.pem.
func KeyFileName(id string, created time.Time, private bool) string {
	ext := ".pub.pem"
	if private {
		ext = ".key.pem"
	}
	return "sam-backup-key-" + created.UTC().Format("20060102") + "-" + ShortID(id) + ext
}

// ParsePrivateKey reads an RSA private key from PEM (PKCS#8 or PKCS#1).
func ParsePrivateKey(b []byte) (*KeyPair, error) {
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("the private key is not a PEM file")
	}
	var k *rsa.PrivateKey
	switch blk.Type {
	case "PRIVATE KEY":
		any, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("private key: %w", err)
		}
		var ok bool
		if k, ok = any.(*rsa.PrivateKey); !ok {
			return nil, errors.New("the private key is not an RSA key")
		}
	case "RSA PRIVATE KEY":
		var err error
		if k, err = x509.ParsePKCS1PrivateKey(blk.Bytes); err != nil {
			return nil, fmt.Errorf("private key: %w", err)
		}
	default:
		return nil, fmt.Errorf("expected a PRIVATE KEY PEM block, got %q", blk.Type)
	}
	if err := k.Validate(); err != nil {
		return nil, fmt.Errorf("private key: %w", err)
	}
	id, err := PublicKeyID(&k.PublicKey)
	if err != nil {
		return nil, err
	}
	return &KeyPair{ID: id, Private: k}, nil
}

// ParsePublicKey reads an RSA public key from PEM and returns its id.
func ParsePublicKey(b []byte) (*rsa.PublicKey, string, error) {
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != "PUBLIC KEY" {
		return nil, "", errors.New("the public key is not a PUBLIC KEY PEM file")
	}
	any, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		return nil, "", fmt.Errorf("public key: %w", err)
	}
	pub, ok := any.(*rsa.PublicKey)
	if !ok {
		return nil, "", errors.New("the public key is not an RSA key")
	}
	id, err := PublicKeyID(pub)
	return pub, id, err
}
