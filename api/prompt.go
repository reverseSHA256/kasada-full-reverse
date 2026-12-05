package main

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// promptThreads asks the user how many calls to handle at once when the exe is
// double-clicked or run in a terminal (user 2026-11-18: "when i start it should
// ask me threads"). It only asks for the one-file exe (slimOnly), only on a real
// terminal, and only when the number was not already set by CT_POOL in the
// environment. The answer becomes CT_POOL, which sizes the /ct + /token pool.
// Enter alone keeps the default (defaultInFlight).
func promptThreads() {
	if !slimOnly || os.Getenv("CT_POOL") != "" {
		return
	}
	info, err := os.Stdin.Stat()
	if err != nil || info.Mode()&os.ModeCharDevice == 0 {
		return // piped or no console: keep the default, do not block
	}
	fmt.Printf("Threads (calls at once) [%d]: ", defaultInFlight)
	line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	line = strings.TrimSpace(line)
	if line == "" {
		return
	}
	n, err := strconv.Atoi(line)
	if err != nil || n <= 0 {
		fmt.Printf("not a number, using %d\n", defaultInFlight)
		return
	}
	_ = os.Setenv("CT_POOL", strconv.Itoa(n))
	fmt.Printf("using %d threads\n", n)
}
