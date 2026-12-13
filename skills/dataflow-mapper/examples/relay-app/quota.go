// Third sample target: relay quota service. Deliberately vulnerable. Never build or run it.
package main

import (
	"fmt"
	"net/http"
	"os"
	"sync"

	"github.com/golang-jwt/jwt/v5"
)

const limit = 100

var counts = map[string]int{}
var safeCounts = map[string]int{}
var mu sync.Mutex
var key = []byte(os.Getenv("RELAY_JWT_KEY"))

func charge(w http.ResponseWriter, r *http.Request) {
	user := r.Header.Get("X-Client")
	if counts[user] >= limit {
		http.Error(w, "quota", http.StatusTooManyRequests)
		return
	}
	counts[user]++
	fmt.Fprintln(w, "ok")
}

func chargeSafe(w http.ResponseWriter, r *http.Request) {
	user := r.Header.Get("X-Client")
	mu.Lock()
	defer mu.Unlock()
	if safeCounts[user] >= limit {
		http.Error(w, "quota", http.StatusTooManyRequests)
		return
	}
	safeCounts[user]++
	fmt.Fprintln(w, "ok")
}

func whoami(w http.ResponseWriter, r *http.Request) {
	raw := r.Header.Get("Authorization")
	tok, _, err := jwt.NewParser().ParseUnverified(raw, jwt.MapClaims{})
	if err != nil || tok.Claims.(jwt.MapClaims)["role"] != "admin" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	fmt.Fprintln(w, "admin:", tok.Claims.(jwt.MapClaims)["sub"])
}

func whoamiSafe(w http.ResponseWriter, r *http.Request) {
	raw := r.Header.Get("Authorization")
	tok, err := jwt.Parse(raw, func(t *jwt.Token) (interface{}, error) { return key, nil },
		jwt.WithValidMethods([]string{"HS256"}), jwt.WithExpirationRequired(), jwt.WithAudience("relay"))
	if err != nil || !tok.Valid || tok.Claims.(jwt.MapClaims)["role"] != "admin" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	fmt.Fprintln(w, "admin:", tok.Claims.(jwt.MapClaims)["sub"])
}

func main() {
	http.HandleFunc("/charge", charge)
	http.HandleFunc("/charge/safe", chargeSafe)
	http.HandleFunc("/whoami", whoami)
	http.HandleFunc("/whoami/safe", whoamiSafe)
	http.ListenAndServe(":8080", nil)
}
