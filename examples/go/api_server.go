// Example: API server with DDoS detection
// Run: go run api_server.go
package main

import (
	"fmt"
	"math/rand"

	aw "github.com/developerannaliese/anniewatch-go"
)

func main() {
	fmt.Println("\n  anniewatch — DDoS detection example")
	fmt.Println("  ────────────────────────────────────\n")

	// Normal traffic
	fmt.Println("  Phase 1: Normal traffic (100 requests)...")
	for i := 0; i < 100; i++ {
		aw.Log(aw.Info, "GET /api/data 200")
		if rand.Intn(20) == 0 {
			aw.Log(aw.Error, "GET /api/data 500 — db timeout")
		}
	}
	fmt.Printf("  Health: %d/100\n\n", aw.Health())

	// DDoS attack
	fmt.Println("  Phase 2: DDoS attack (500 auth failures)...")
	for i := 0; i < 500; i++ {
		aw.Log(aw.Error, fmt.Sprintf("POST /login 401 — invalid credentials from 10.0.0.%d", rand.Intn(255)))
	}

	r := aw.Audit()
	fmt.Printf("\n  Health: %d/100\n", r.Health)
	anomaly := "no"
	if r.IsAnomaly {
		anomaly = "YES"
	}
	fmt.Printf("  Anomaly detected: %s\n", anomaly)
	fmt.Printf("  Error rate: %d%%\n", int(r.ErrorRate*100))
	fmt.Println("  Top errors:")
	for i, g := range r.TopErrors {
		if i >= 5 {
			break
		}
		sample := g.Sample
		if len(sample) > 60 {
			sample = sample[:60]
		}
		fmt.Printf("    %dx  %s\n", g.Count, sample)
	}
	fmt.Println("\n  ────────────────────────────────────")
}
