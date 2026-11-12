package main

import (
	"bufio"
	"fmt"
	"log"
	"os"
	"go-lab-w3/utils/crack"

	
)


const targetHash = "6a85dfd77d9cb35770c9dc6728d73d3f"


func main (){
	wordlistPath := "wordlists/nord_vpn.txt"

	file, err := os.Open(wordlistPath)
	if err != nil {
		log.Fatalf("Open wordlist fail: %v", err)

	}
	defer file.Close()
	fmt.Printf("Starting MD5 crack\nTarget hash: %s\nWordlist: %s\n", targetHash, wordlistPath)

	scanner := bufio.NewScanner(file)

	var attempts int
	var crackedPassword string
	var found bool 

	for scanner.Scan () {
		word := scanner.Text()
		attempts++

		hash := crack.HashMD5(word)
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


