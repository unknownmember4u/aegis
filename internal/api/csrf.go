package api

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	sessionCookieName = "aegis_session"
	csrfCookieName    = "aegis_csrf"
	csrfHeaderName    = "X-CSRF-Token"
	csrfTokenBytes    = 32
	csrfTokenLen      = 43
)

func generateCSRFToken() (string, error) {
	var buf [csrfTokenBytes]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf[:]), nil
}

func isValidCSRFToken(raw string) bool {
	if len(raw) != csrfTokenLen {
		return false
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(raw)
	if err != nil || len(decoded) != csrfTokenBytes {
		return false
	}
	var zeros [csrfTokenBytes]byte
	return subtle.ConstantTimeCompare(decoded, zeros[:]) != 1
}

func (s *server) setSessionCookie(w http.ResponseWriter, rawToken string, expiresAt time.Time) {
	maxAge := int(time.Until(expiresAt).Seconds())
	if maxAge < 0 {
		maxAge = 0
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    rawToken,
		Path:     "/",
		Expires:  expiresAt.UTC(),
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   s.cookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *server) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		Expires:  time.Unix(0, 0).UTC(),
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   s.cookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *server) setCSRFCookie(w http.ResponseWriter, token string) {
	maxAge := int(s.sessionTTL.Seconds())
	if maxAge <= 0 {
		maxAge = 12 * 3600
	}
	http.SetCookie(w, &http.Cookie{
		Name:     csrfCookieName,
		Value:    token,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   s.cookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
}

func extractCookieSingle(r *http.Request, name string) (string, bool) {
	var found string
	count := 0
	for _, c := range r.Cookies() {
		if c.Name == name {
			count++
			found = c.Value
		}
	}
	if count != 1 || found == "" {
		return "", false
	}
	return found, true
}

func extractSessionCookie(r *http.Request) (string, bool) {
	return extractCookieSingle(r, sessionCookieName)
}

func (s *server) handleGetCSRF(w http.ResponseWriter, r *http.Request) {
	token, err := generateCSRFToken()
	if err != nil {
		s.logger.Error("failed to generate CSRF token", "request_id", RequestIDFromContext(r.Context()), "error", err.Error())
		s.writeError(w, r, http.StatusInternalServerError, "internal_error", "internal server error")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	s.setCSRFCookie(w, token)
	writeJSON(w, http.StatusOK, map[string]string{
		"csrf_token": token,
	})
}

func (s *server) csrfMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			next.ServeHTTP(w, r)
			return
		}

		// Defense-in-depth Fetch Metadata validation when supplied by browser.
		fetchSiteVals := r.Header.Values("Sec-Fetch-Site")
		if len(fetchSiteVals) > 1 {
			s.writeError(w, r, http.StatusForbidden, "csrf_invalid", "cross-site request rejected")
			return
		}
		if len(fetchSiteVals) == 1 {
			fetchSite := strings.ToLower(strings.TrimSpace(fetchSiteVals[0]))
			if fetchSite != "" && fetchSite != "same-origin" && fetchSite != "none" {
				s.writeError(w, r, http.StatusForbidden, "csrf_invalid", "cross-site request rejected")
				return
			}
		}
		if fetchMode := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Mode"))); fetchMode == "navigate" {
			s.writeError(w, r, http.StatusForbidden, "csrf_invalid", "navigation request rejected for state-changing API endpoint")
			return
		}

		if !s.isTrustedOriginRequest(r) {
			s.writeError(w, r, http.StatusForbidden, "csrf_invalid", "untrusted or missing request origin")
			return
		}

		csrfCookieVal, ok := extractCookieSingle(r, csrfCookieName)
		if !ok || !isValidCSRFToken(csrfCookieVal) {
			s.writeError(w, r, http.StatusForbidden, "csrf_invalid", "missing or invalid CSRF cookie")
			return
		}

		csrfHeaderVals := r.Header.Values(csrfHeaderName)
		if len(csrfHeaderVals) != 1 {
			s.writeError(w, r, http.StatusForbidden, "csrf_invalid", "missing or invalid CSRF token header")
			return
		}
		csrfHeader := strings.TrimSpace(csrfHeaderVals[0])
		if !isValidCSRFToken(csrfHeader) {
			s.writeError(w, r, http.StatusForbidden, "csrf_invalid", "missing or invalid CSRF token header")
			return
		}

		if subtle.ConstantTimeCompare([]byte(csrfHeader), []byte(csrfCookieVal)) != 1 {
			s.writeError(w, r, http.StatusForbidden, "csrf_invalid", "CSRF token mismatch")
			return
		}

		next.ServeHTTP(w, r)
	})
}

func (s *server) isTrustedOriginRequest(r *http.Request) bool {
	if len(s.trustedOrigins) == 0 {
		return false
	}

	originVals := r.Header.Values("Origin")
	if len(originVals) > 1 {
		return false
	}
	if len(originVals) == 1 {
		originHeader := strings.TrimSpace(originVals[0])
		if originHeader != "" {
			normalized, ok := normalizeOriginHeader(originHeader)
			if !ok {
				return false
			}
			_, trusted := s.trustedOrigins[normalized]
			return trusted
		}
	}

	refererVals := r.Header.Values("Referer")
	if len(refererVals) > 1 {
		return false
	}
	if len(refererVals) == 1 {
		refererHeader := strings.TrimSpace(refererVals[0])
		if refererHeader != "" {
			normalized, ok := normalizeRefererOrigin(refererHeader)
			if !ok {
				return false
			}
			_, trusted := s.trustedOrigins[normalized]
			return trusted
		}
	}

	return false
}

func normalizeOriginHeader(raw string) (string, bool) {
	if raw == "" || strings.EqualFold(raw, "null") {
		return "", false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme != "http" && scheme != "https") || u.Host == "" || u.User != nil || u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.Fragment != "" {
		return "", false
	}
	return scheme + "://" + strings.ToLower(u.Host), true
}

func normalizeRefererOrigin(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme != "http" && scheme != "https") || u.Host == "" || u.User != nil {
		return "", false
	}
	return scheme + "://" + strings.ToLower(u.Host), true
}
