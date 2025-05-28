package webserver

import (
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"synackspoofer/pkg/models"
	"time"
)

func saveRequestData(w http.ResponseWriter, r *http.Request, httpQueue chan models.HTTPRequest) {
	// Parse the form data and insert it into the httpQueue

	// Make r.header a string
	headers := ""
	for key, values := range r.Header {
		for _, value := range values {
			headers += fmt.Sprintf("%s: %s\n", key, value)
		}
	}

	bodyBytes, _ := io.ReadAll(r.Body)
	bodyString := string(bodyBytes)

	httpQueue <- models.HTTPRequest{
		Method:     r.Method,
		URL:        r.URL.String(),
		Headers:    headers,
		Body:       bodyString,
		RemoteAddr: r.RemoteAddr,
		UserAgent:  r.Header.Get("User-Agent"),
	}
	http.Redirect(w, r, "/admin", http.StatusFound)
}

func loginHandler(w http.ResponseWriter, r *http.Request) {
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

func uplHandler(w http.ResponseWriter, r *http.Request) {
	log.Printf("Upl request..")
	if r.Method == http.MethodGet {
		// Serve the upload HTML page from file
		uplHtml, err := os.ReadFile("./pkg/webserver/cached_html/upl.html")
		if err != nil {
			http.Error(w, "Error reading upload page", http.StatusInternalServerError)
			return
		}
		fmt.Fprint(w, string(uplHtml))
		return
	}

	if r.Method == http.MethodPost {
		err := r.ParseMultipartForm(50 << 20)
		if err != nil {
			http.Error(w, "Error parsing form data", http.StatusBadRequest)
			return
		}

		file, handler, err := r.FormFile("upload")
		if err != nil {
			http.Error(w, "Error retrieving the file", http.StatusBadRequest)
			return
		}
		defer file.Close()

		// uploadDir := "./uploads"
		// os.MkdirAll(uploadDir, os.ModePerm)

		// filePath := fmt.Sprintf("%s/%s", uploadDir, handler.Filename)
		// dst, err := os.Create(filePath)
		// if err != nil {
		// 	http.Error(w, "Error saving the file", http.StatusInternalServerError)
		// 	return
		// }
		// defer dst.Close()

		// _, err = io.Copy(dst, file)
		// if err != nil {
		// 	http.Error(w, "Error writing the file", http.StatusInternalServerError)
		// 	return
		// }

		log.Printf("✅ File uploaded from %s: %s (%d bytes)", r.RemoteAddr, handler.Filename, handler.Size)
		fmt.Fprintf(w, "✅ Upload successful: %s", handler.Filename)
		return
	}

	http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
}

// func handleLoginData(w http.ResponseWriter, r *http.Request, httpQueue chan models.HTTPRequest) {
// 	username := r.FormValue("username")
// 	password := r.FormValue("password")
// 	userAgent := r.Header.Get("User-Agent")

// 	// TODO: Save this data to the database
// 	log.Printf("Received login data from %s, UserAgent: %s, username:%s, pwd: %s time: %s\n",
// 		r.RemoteAddr, userAgent, username, password, time.Now().Format(time.RFC3339))
// 	log.Printf("Username: %s, Password: %s\n", username, r)

// 	http.Redirect(w, r, "/admin", http.StatusFound)
// }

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
func StartHTTPServer(httpQueue chan models.HTTPRequest) {
	http.HandleFunc("/logout", logoutHandler)
	http.HandleFunc("/login", loginHandler)

	http.HandleFunc("/verify", func(w http.ResponseWriter, r *http.Request) {
		saveRequestData(w, r, httpQueue)
	})

	http.HandleFunc("/verifyNewUser", func(w http.ResponseWriter, r *http.Request) {
		saveRequestData(w, r, httpQueue)
	})

	http.HandleFunc("/admin", adminHandler)
	http.HandleFunc("/upl", uplHandler)
	http.HandleFunc("/", loginHandler)

	port := ":80" // Listen on port 80 for HTTP
	fmt.Println("Starting HTTP server on port", port)
	err := http.ListenAndServe(port, nil)
	if err != nil {
		log.Fatalf("HTTP server error: %v", err)
	}
}
