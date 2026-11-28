// avcheck is a small health probe for the private scanner, without TCP or shell parsing.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"github.com/vexner67/safelink/internal/scanner"
	"os"
	"time"
)

func main() {
	socket := flag.String("socket", "/run/safelink-clamd/clamd.sock", "private clamd socket")
	age := flag.Duration("max-age", scanner.DefaultMaxDatabaseAge, "maximum signature age")
	flag.Parse()
	client := scanner.Clamd{Socket: *socket, MaxDatabaseAge: *age}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := client.Ready(ctx); err != nil {
		os.Stderr.WriteString("antivirus unavailable or signatures stale\n")
		os.Exit(1)
	}
	status, err := client.Status(ctx)
	if err != nil {
		os.Exit(1)
	}
	json.NewEncoder(os.Stdout).Encode(status)
}
