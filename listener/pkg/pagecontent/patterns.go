package pagecontent

import (
	"regexp"
)

// Common patterns for login pages
var loginPathPatterns = []*regexp.Regexp{
	regexp.MustCompile(`^/(login|signin|auth|account|access)(\.(php|html|aspx?|jsp))?$`),
	regexp.MustCompile(`^/$`), // Root often redirects to login or is a login page
	regexp.MustCompile(`^/index(\.(php|html|aspx?|jsp))?$`),
}

// Common patterns for admin login/access pages
var adminPathPatterns = []*regexp.Regexp{
	regexp.MustCompile(`^/admin(/.*)?(\.(php|html|aspx?|jsp))?$`),
	regexp.MustCompile(`^/administrator(/.*)?(\.(php|html|aspx?|jsp))?$`),
	regexp.MustCompile(`^/wp-admin(/.*)?$`),
	regexp.MustCompile(`^/wp-login(\.php)?$`),
	regexp.MustCompile(`^/webadmin$`),
	regexp.MustCompile(`^/manage$`),
}

// Common patterns for upload functionality
var uploadPathPatterns = []*regexp.Regexp{
	regexp.MustCompile(`^/upload(\.(php|html|aspx?|jsp))?$`),
	regexp.MustCompile(`^/upl(\.html)?$`), // From your previous example
	regexp.MustCompile(`^/submitfile$`),
	regexp.MustCompile(`^/file-upload$`),
}

// Common patterns for logout
var logoutPathPatterns = []*regexp.Regexp{
	regexp.MustCompile(`^/logout(\.(php|html|aspx?|jsp))?$`),
	regexp.MustCompile(`^/signout(\.(php|html|aspx?|jsp))?$`),
}

// Common patterns for general forms (e.g., contact, forms, surveys, input pages)
var formPathPatterns = []*regexp.Regexp{
	regexp.MustCompile(`^/form(\.(php|html|aspx?|jsp))?$`),
	regexp.MustCompile(`^/forms?(/.*)?(\.(php|html|aspx?|jsp))?$`),
	regexp.MustCompile(`^/contact(\.(php|html|aspx?|jsp))?$`),
	regexp.MustCompile(`^/feedback(\.(php|html|aspx?|jsp))?$`),
	regexp.MustCompile(`^/submit(\.(php|html|aspx?|jsp))?$`),
	regexp.MustCompile(`^/survey(\.(php|html|aspx?|jsp))?$`),
	regexp.MustCompile(`^/questionnaire(\.(php|html|aspx?|jsp))?$`),
	regexp.MustCompile(`^/form-handler(\.(php|html|aspx?|jsp))?$`),
}

var gitPathPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)^/\.git/config$`),
	regexp.MustCompile(`(?i)^/\.git/HEAD$`),
	regexp.MustCompile(`(?i)^/\.git/index$`),
	regexp.MustCompile(`(?i)^/\.git/objects/.*`),
	regexp.MustCompile(`(?i)^/\.git/info/.*`),
	regexp.MustCompile(`(?i)^/\.git/logs/.*`),
	regexp.MustCompile(`(?i)^/\.git/refs/.*`),
	regexp.MustCompile(`(?i)^/\.git/packed-refs$`),
}


// For the .env file
var environmentFilePatterns = []*regexp.Regexp{
	// 1. Specifically for ".env" files with arbitrary extensions
	regexp.MustCompile(`(?i)^/\.env(\.[a-z0-9_.-]+)*([~]|(\.(bak|old|backup|swp|swo|tmp|temp)))?(\?.*)?$`),

	// 2. For common general "env" or "config" type filenames at root or common subdirectories
	regexp.MustCompile(`(?i)^/([a-z0-9_.-]+/)*(env|environment|settings|config|configuration|credentials|secrets|keys?|vars|conf|parameters)(\.[a-z0-9_.-]+)*([~]|(\.(bak|old|backup|swp|swo|tmp|temp)))?(\?.*)?$`),

	// 3. For common application-specific config files that often hold environment variables
	regexp.MustCompile(`(?i)^/([a-z0-9_.-]+/)*(wp-config\.php|config\.inc\.php|LocalSettings\.php|settings\.php|database\.yml|parameters\.yml|secrets\.yml|appsettings\.json|web\.config)(\.(bak|old|backup))?(\?.*)?$`),

	// 4 For specific paths known to expose environment variables in some frameworks/setups (less common directly via web, but probes exist)
	//    - Matches: /proc/self/environ (very unlikely via web), /_ignition/execute-solution (Laravel debug)
	regexp.MustCompile(`(?i)^/(proc/self/environ|_ignition/execute-solution|actuator/env|debug/pprof/cmdline)(\?.*)?$`),
}

// isPathMatch checks if the given path matches any of the provided regex patterns.
func isPathMatch(path string, patterns []*regexp.Regexp) bool {
	for _, pattern := range patterns {
		if pattern.MatchString(path) {
			return true
		}
	}
	return false
}
