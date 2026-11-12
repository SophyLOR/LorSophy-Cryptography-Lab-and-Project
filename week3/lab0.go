package main

import (
	"bufio"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	"golang.org/x/crypto/sha3"
)

func main() {
	reader := bufio.NewReader(os.Stdin)

	fmt.Println("Name + Hashing Program")
	fmt.Print("Please input value 1: ")
	input1, _ := reader.ReadString('\n')
	input1 = strings.TrimSpace(input1)

	fmt.Print("Please input value 2: ")
	input2, _ := reader.ReadString('\n')
	input2 = strings.TrimSpace(input2)

	fmt.Println()
	proofMe(input1, input2)
}

func proofMe(txt1, txt2 string) {
	algorithms := []struct {
		name string
		hash func([]byte) string
	}{
		{"MD5", func(b []byte) string { h := md5.Sum(b); return hex.EncodeToString(h[:]) }},
		{"SHA1", func(b []byte) string { h := sha1.Sum(b); return hex.EncodeToString(h[:]) }},
		{"SHA256", func(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }},
		{"SHA512", func(b []byte) string { h := sha512.Sum512(b); return hex.EncodeToString(h[:]) }},
		{"SHA3", func(b []byte) string { h := sha3.Sum256(b); return hex.EncodeToString(h[:]) }},
	}

	b1, b2 := []byte(txt1), []byte(txt2)

	for _, algo := range algorithms {
		outA := algo.hash(b1)
		outB := algo.hash(b2)
		match := "Match!"
		if outA != outB {
			match = "No Match!"
		}
		fmt.Printf("Hash (%s) : Output A / Output B => %s\n", algo.name, match)
	}
}