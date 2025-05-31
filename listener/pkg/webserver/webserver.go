package webserver

import (
	"database/sql"
	b64 "encoding/base64"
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
		TimeStamp:  time.Now(),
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

func uplHandler(uploadQueue chan models.UploadRequest) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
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

			fileBytes, err := io.ReadAll(file)
			if err != nil {
				http.Error(w, "Error reading file", http.StatusInternalServerError)
				return
			}

			base64Content := b64.StdEncoding.EncodeToString(fileBytes)

			uploadQueue <- models.UploadRequest{
				Timestamp:     time.Now(),
				Filename:      handler.Filename,
				ContentBase64: base64Content,
				ContentType:   handler.Header.Get("Content-Type"),
				RemoteAddr:    r.RemoteAddr,
				UserAgent:     r.Header.Get("User-Agent"),
			}

			log.Printf("✅ File uploaded from %s: %s (%d bytes)", r.RemoteAddr, handler.Filename, handler.Size)
			fmt.Fprintf(w, "✅ Upload successful: %s", handler.Filename)
			return
		}

		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
	}
}

func downloadHandler(w http.ResponseWriter, r *http.Request) {
	filename := r.URL.Query().Get("name")
	if filename == "" {
		http.Error(w, "Filename is required", http.StatusBadRequest)
		return
	}

	db, err := sql.Open("clickhouse", "tcp://clickhouse:9000?username=hackinglab&password=password&database=views")
	if err != nil {
		http.Error(w, "Database connection error", http.StatusInternalServerError)
		return
	}
	defer db.Close()

	var base64Content, contentType string
	err = db.QueryRow("SELECT content_base64, content_type FROM http_uploads WHERE filename = ? LIMIT 1", filename).Scan(&base64Content, &contentType)
	if err != nil {
		http.Error(w, "File not found", http.StatusNotFound)
		return
	}

	data, err := b64.StdEncoding.DecodeString(base64Content)
	if err != nil {
		http.Error(w, "Error decoding file", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Disposition", "attachment; filename="+filename)
	w.Header().Set("Content-Type", contentType)
	w.Write(data)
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
func StartHTTPServer(httpQueue chan models.HTTPRequest, uploadQueue chan models.UploadRequest) {
	http.HandleFunc("/logout", logoutHandler)
	http.HandleFunc("/login", loginHandler)

	http.HandleFunc("/verify", func(w http.ResponseWriter, r *http.Request) {
		saveRequestData(w, r, httpQueue)
	})

	http.HandleFunc("/verifyNewUser", func(w http.ResponseWriter, r *http.Request) {
		saveRequestData(w, r, httpQueue)
	})

	http.HandleFunc("/admin", adminHandler)

	// upload and download
	http.HandleFunc("/upl", uplHandler(uploadQueue))
	http.HandleFunc("/download", downloadHandler)

	http.HandleFunc("/", loginHandler)

	port := ":80" // Listen on port 80 for HTTP
	fmt.Println("Starting HTTP server on port", port)
	err := http.ListenAndServe(port, nil)
	if err != nil {
		log.Fatalf("HTTP server error: %v", err)
	}
}
