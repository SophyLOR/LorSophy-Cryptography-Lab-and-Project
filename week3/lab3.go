package main

import (
	"bufio"
	"fmt"
	"log"
	"os"
	"go-lab-w3/utils/crack"
)


const targetHash = "485f5c36c6f8474f53a3b0e361369ee3e32ee0de2f368b87b847dd23cb284b316bb0f026ada27df76c31ae8fa8696708d14b4d8fa352dbd8a31991b90ca5dd38"

func main() {
	wordlistPath := "wordlists/nord_vpn.txt"

	file, err := os.Open(wordlistPath)
	if err != nil {
		log.Fatalf("failed to open wordlist: %v", err)
	}
	defer file.Close()

	fmt.Printf("Starting SHA512 crack\nTarget hash: %s\nWordlist: %s\n", targetHash, wordlistPath)

		scanner := bufio.NewScanner(file)

	var attempts int
	var crackedPassword string
	var found bool 

	for scanner.Scan () {
		word := scanner.Text()
		attempts++

		hash := crack.HashSHA512(word)
		fmt.Printf("[%d] trying %q = %s\n", attempts, word, hash)

		if hash == targetHash {
			found = true
			crackedPassword = word
			break
		}

	}

	if err := scanner.Err(); err != nil {
		log.Fatalf("Error reading wordlist: %v", err)
	}
	if found {
		fmt.Printf("\nPassword found\n %d attempts.\n", attempts)
		fmt.Printf("\nPassword: %s\n", crackedPassword)
	} else {
		fmt.Println("\nPassword not found.")
	}
}