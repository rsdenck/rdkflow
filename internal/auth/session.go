package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"time"

	"rdkflow/internal/rbac"
)

type Session struct {
	Username string     `json:"u"`
	Name     string     `json:"n"`
	Role     rbac.Role  `json:"r"`
	Expires  time.Time  `json:"e"`
}

func secret() []byte {
	s := os.Getenv("RDK_SESSION_SECRET")
	if s == "" { s = "rdkflow-dev-secret-change-me" }
	return []byte(s)
}

const cookieName = "rdk_session"

func Sign(sess Session) (string, error) {
	b, err := json.Marshal(sess)
	if err != nil { return "", err }
	payload := base64.RawURLEncoding.EncodeToString(b)
	mac := hmac.New(sha256.New, secret())
	mac.Write([]byte(payload))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return payload + "." + sig, nil
}

func Verify(token string) (*Session, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 2 { return nil, false }
	mac := hmac.New(sha256.New, secret())
	mac.Write([]byte(parts[0]))
	want := mac.Sum(nil)
	got, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || !hmac.Equal(want, got) { return nil, false }
	b, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil { return nil, false }
	var s Session
	if err := json.Unmarshal(b, &s); err != nil { return nil, false }
	if time.Now().After(s.Expires) { return nil, false }
	return &s, true
}

func SetCookie(w http.ResponseWriter, sess Session) error {
	tok, err := Sign(sess)
	if err != nil { return err }
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: tok, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode, Expires: sess.Expires})
	return nil
}

func ClearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteLaxMode})
}

func FromRequest(r *http.Request) (*Session, bool) {
	c, err := r.Cookie(cookieName)
	if err != nil { return nil, false }
	return Verify(c.Value)
}
