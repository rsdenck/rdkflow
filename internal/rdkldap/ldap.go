package rdkldap

import (
	"crypto/tls"
	"fmt"
	"os"
	"strings"
	"time"

	ldap "github.com/go-ldap/ldap/v3"
)

type Config struct {
	URL        string
	BaseDN     string
	BindDN     string
	BindPass   string
	UserFilter string // e.g. "(uid=%s)" or "(sAMAccountName=%s)"
	StartTLS   bool
	Insecure   bool
	Timeout    time.Duration
}

type User struct {
	Username string
	DN       string
	Email    string
	Name     string
	Groups   []string
}

func ConfigFromEnv() Config {
	cfg := Config{
		URL:        os.Getenv("RDK_LDAP_URL"),
		BaseDN:     os.Getenv("RDK_LDAP_BASE_DN"),
		BindDN:     os.Getenv("RDK_LDAP_BIND_DN"),
		BindPass:   os.Getenv("RDK_LDAP_BIND_PASS"),
		UserFilter: os.Getenv("RDK_LDAP_USER_FILTER"),
		StartTLS:   os.Getenv("RDK_LDAP_STARTTLS") == "true",
		Insecure:   os.Getenv("RDK_LDAP_INSECURE") == "true",
		Timeout:    5 * time.Second,
	}
	if cfg.UserFilter == "" {
		cfg.UserFilter = "(uid=%s)"
	}
	return cfg
}

func (c Config) Enabled() bool { return c.URL != "" && c.BaseDN != "" }

func (c Config) Authenticate(username, password string) (*User, error) {
	if username == "" || password == "" {
		return nil, fmt.Errorf("empty credentials")
	}
	if !c.Enabled() {
		return nil, fmt.Errorf("ldap not configured")
	}

	conn, err := ldap.DialURL(c.URL, ldap.DialWithTLSConfig(&tls.Config{InsecureSkipVerify: c.Insecure}))
	if err != nil {
		return nil, fmt.Errorf("ldap dial: %w", err)
	}
	defer conn.Close()
	conn.SetTimeout(c.Timeout)

	if c.StartTLS {
		if err := conn.StartTLS(&tls.Config{InsecureSkipVerify: c.Insecure}); err != nil {
			return nil, fmt.Errorf("ldap starttls: %w", err)
		}
	}

	if c.BindDN != "" {
		if err := conn.Bind(c.BindDN, c.BindPass); err != nil {
			return nil, fmt.Errorf("ldap service bind: %w", err)
		}
	}

	filter := fmt.Sprintf(c.UserFilter, ldap.EscapeFilter(username))
	req := ldap.NewSearchRequest(c.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 1, int(c.Timeout.Seconds()), false, filter, []string{"dn", "uid", "cn", "mail", "displayName", "memberOf"}, nil)
	res, err := conn.Search(req)
	if err != nil {
		return nil, fmt.Errorf("ldap search: %w", err)
	}
	if len(res.Entries) == 0 {
		return nil, fmt.Errorf("user not found")
	}
	entry := res.Entries[0]
	userDN := entry.DN

	if err := conn.Bind(userDN, password); err != nil {
		return nil, fmt.Errorf("invalid credentials")
	}

	u := &User{Username: username, DN: userDN, Email: entry.GetAttributeValue("mail"), Name: entry.GetAttributeValue("displayName")}
	if u.Name == "" { u.Name = entry.GetAttributeValue("cn") }
	if u.Name == "" { u.Name = username }
	for _, g := range entry.GetAttributeValues("memberOf") {
		g = strings.TrimSpace(g)
		if g != "" { u.Groups = append(u.Groups, g) }
	}
	return u, nil
}
