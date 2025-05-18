package webserver

import (
	"fmt"
	"log"
	"net/http"
	"os"
	"time"
)

// TODO: Save this data to the database
func saveRequestData(r *http.Request) {
	log.Printf("Received request from %s, UserAgent: %s, time: %s\n",
		r.RemoteAddr, r.Header.Get("User-Agent"), time.Now().Format(time.RFC3339))
}

func loginHandler(w http.ResponseWriter, r *http.Request) {
	saveRequestData(r)

	loginHtml, err := os.ReadFile("./pkg/webserver/cached_html/login.html")
	if err != nil {
		http.Error(w, "Error reading login page", http.StatusInternalServerError)
		return
	}
	fmt.Fprint(w, string(loginHtml))
}

// TODO: Think of a better admin page to extract more information / input
func adminHandler(w http.ResponseWriter, r *http.Request) {
	adminHtml, err := os.ReadFile("./pkg/webserver/cached_html/admin.html")
	if err != nil {
		http.Error(w, "Error reading admin page", http.StatusInternalServerError)
		return
	}
	fmt.Fprint(w, string(adminHtml))
}

func handleLoginData(w http.ResponseWriter, r *http.Request) {
	username := r.FormValue("username")
	password := r.FormValue("password")
	userAgent := r.Header.Get("User-Agent")

	// TODO: Save this data to the database
	log.Printf("Received login data from %s, UserAgent: %s, username:%s, pwd: %s time: %s\n",
		r.RemoteAddr, userAgent, username, password, time.Now().Format(time.RFC3339))
	log.Printf("Username: %s, Password: %s\n", username, password)

	// TODO: Save this data to the database
	saveRequestData(r)

	http.Redirect(w, r, "/admin", http.StatusFound)
}

func logoutHandler(w http.ResponseWriter, r *http.Request) {
	log.Printf("Received logout request from %s, UserAgent: %s, time: %s\n",
		r.RemoteAddr, r.Header.Get("User-Agent"), time.Now().Format(time.RFC3339))

	logoutHtml, err := os.ReadFile("./pkg/webserver/cached_html/logout.html")
	if err != nil {
		http.Error(w, "Error reading logout page", http.StatusInternalServerError)
		return
	}
	fmt.Fprint(w, string(logoutHtml))
}

// TODO: Think of more ways to extract information as to the intentions of the user
// Perhaps file uploads / changes to standard config files
// TODO: Use LLM prompting to get different pages for certain requests

// Question: Should we track the path the user takes (like login -> admin -> logout)
func StartHTTPServer() {
	http.HandleFunc("/logout", logoutHandler)
	http.HandleFunc("/login", loginHandler)
	http.HandleFunc("/login.php", loginHandler)
	http.HandleFunc("/login.html", loginHandler)
	http.HandleFunc("/verify", handleLoginData)
	http.HandleFunc("/admin", adminHandler)
	http.HandleFunc("/", loginHandler)

	port := ":80" // Listen on port 80 for HTTP
	fmt.Println("Starting HTTP server on port", port)
	err := http.ListenAndServe(port, nil)
	if err != nil {
		log.Fatalf("HTTP server error: %v", err)
	}
}
