package main

import (
	"bufio"
	"fmt"
	"log"
	"os"
	"go-lab-w3/utils/crack"

	
)


const targetHash = "aa1c7d931cf140bb35a5a16adeb83a551649c3b9"


func main() {
	wordlistPath := "wordlists/nord_vpn.txt"

	file, err := os.Open(wordlistPath)
	if err != nil {
		log.Fatalf("failed to open wordlist: %v", err)
	}
	defer file.Close()

	fmt.Printf("Starting SHA1 crack\nTarget hash: %s\nWordlist: %s\n", targetHash, wordlistPath)

		scanner := bufio.NewScanner(file)

	var attempts int
	var crackedPassword string
	var found bool 

	for scanner.Scan () {
		word := scanner.Text()
		attempts++

		hash := crack.HashSHA1(word)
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