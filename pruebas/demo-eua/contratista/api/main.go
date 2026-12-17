// Federal Tickets API (EXAMPLE: old cryptography on purpose).
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"fmt"
)

func firmarTicket(datos []byte) ([]byte, error) {
	llave, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // ECDSA P-256
	if err != nil {
		return nil, err
	}
	huella := sha1.Sum(datos) // SHA-1
	return ecdsa.SignASN1(rand.Reader, llave, huella[:])
}

func main() {
	fmt.Println("tickets listo")
}
