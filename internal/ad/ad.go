// Package ad talks to Active Directory (Samba AD) over LDAPS.
package ad

import (
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"time"
	"unicode/utf16"

	"github.com/go-ldap/ldap/v3"
)

// Config holds what's needed to reach AD and log in.
type Config struct {
	URL          string
	ServerName   string
	CAFile       string
	BindUser     string
	BindPassword string
}

// Dial opens an LDAPS connection that trusts only the given CA, then binds.
func Dial(c Config) (*ldap.Conn, error) {
	caPEM, err := os.ReadFile(c.CAFile)
	if err != nil {
		return nil, fmt.Errorf("read CA file: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("CA file holds no usable certificate")
	}
	tlsConf := &tls.Config{
		RootCAs:    pool,
		ServerName: c.ServerName,
		MinVersion: tls.VersionTLS12,
	}
	conn, err := ldap.DialURL(c.URL, ldap.DialWithTLSConfig(tlsConf))
	if err != nil {
		return nil, fmt.Errorf("connect: %w", err)
	}
	if err := conn.Bind(c.BindUser, c.BindPassword); err != nil {
		conn.Close()
		return nil, fmt.Errorf("bind as %s: %w", c.BindUser, err)
	}
	return conn, nil
}

// validUsername allows lowercase letters, digits and hyphens, 3 to 20 characters.
// Because nothing else gets through, a username can never inject anything into a DN.
var validUsername = regexp.MustCompile(`^[a-z0-9-]{3,20}$`)

// userAccountControl flags.
const (
	uacAccountDisable = 0x0002
	uacNormalAccount  = 0x0200
)

// RandomPassword returns a long random password that meets AD's complexity rules.
func RandomPassword() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	// 32 random characters, plus one of each kind so the complexity check always passes.
	return base64.RawURLEncoding.EncodeToString(b) + "aA1-", nil
}

// encodePassword puts a password in the format AD's unicodePwd attribute expects:
// wrapped in double quotes and encoded as UTF-16 little-endian.
func encodePassword(pw string) []byte {
	u := utf16.Encode([]rune(`"` + pw + `"`))
	out := make([]byte, len(u)*2)
	for i, r := range u {
		binary.LittleEndian.PutUint16(out[i*2:], r)
	}
	return out
}

// fileTime converts a time to AD's format: 100-nanosecond steps since January 1, 1601 (UTC).
func fileTime(t time.Time) string {
	const secondsFrom1601To1970 = 11644473600
	return strconv.FormatInt((t.Unix()+secondsFrom1601To1970)*10_000_000, 10)
}

// UserDN builds the distinguished name of a user inside an OU.
func UserDN(username, ou string) string {
	return "CN=" + username + "," + ou
}

// CreateDisabledUser adds a disabled user with a random password nobody knows.
func CreateDisabledUser(conn *ldap.Conn, ou, username, upnSuffix, displayName string) (string, error) {
	if !validUsername.MatchString(username) {
		return "", fmt.Errorf("invalid username %q", username)
	}
	pw, err := RandomPassword()
	if err != nil {
		return "", err
	}
	dn := UserDN(username, ou)
	req := ldap.NewAddRequest(dn, nil)
	req.Attribute("objectClass", []string{"top", "person", "organizationalPerson", "user"})
	req.Attribute("sAMAccountName", []string{username})
	req.Attribute("userPrincipalName", []string{username + "@" + upnSuffix})
	req.Attribute("displayName", []string{displayName})
	req.Attribute("unicodePwd", []string{string(encodePassword(pw))})
	req.Attribute("userAccountControl", []string{strconv.Itoa(uacNormalAccount | uacAccountDisable)})
	if err := conn.Add(req); err != nil {
		return "", fmt.Errorf("create %s: %w", dn, err)
	}
	return dn, nil
}

// SetPassword replaces a user's password (an admin-style reset).
func SetPassword(conn *ldap.Conn, dn, pw string) error {
	req := ldap.NewModifyRequest(dn, nil)
	req.Replace("unicodePwd", []string{string(encodePassword(pw))})
	if err := conn.Modify(req); err != nil {
		return fmt.Errorf("set password on %s: %w", dn, err)
	}
	return nil
}

// Enable turns the account on and sets when it expires.
func Enable(conn *ldap.Conn, dn string, expires time.Time) error {
	req := ldap.NewModifyRequest(dn, nil)
	req.Replace("userAccountControl", []string{strconv.Itoa(uacNormalAccount)})
	req.Replace("accountExpires", []string{fileTime(expires)})
	if err := conn.Modify(req); err != nil {
		return fmt.Errorf("enable %s: %w", dn, err)
	}
	return nil
}

// AddToGroup adds a user to a group.
func AddToGroup(conn *ldap.Conn, groupDN, userDN string) error {
	req := ldap.NewModifyRequest(groupDN, nil)
	req.Add("member", []string{userDN})
	if err := conn.Modify(req); err != nil {
		return fmt.Errorf("add %s to %s: %w", userDN, groupDN, err)
	}
	return nil
}

// DeleteUser removes a user. A user that doesn't exist counts as success.
func DeleteUser(conn *ldap.Conn, dn string) error {
	err := conn.Del(ldap.NewDelRequest(dn, nil))
	if err != nil && !ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
		return fmt.Errorf("delete %s: %w", dn, err)
	}
	return nil
}

// RemoveFromGroup removes a user from a group.
func RemoveFromGroup(conn *ldap.Conn, groupDN, userDN string) error {
	req := ldap.NewModifyRequest(groupDN, nil)
	req.Delete("member", []string{userDN})
	if err := conn.Modify(req); err != nil {
		return fmt.Errorf("remove %s from %s: %w", userDN, groupDN, err)
	}
	return nil
}
