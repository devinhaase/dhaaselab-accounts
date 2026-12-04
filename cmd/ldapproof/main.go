// Command ldapproof checks that the app can reach AD over LDAPS
// and log in (bind) as the service account.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log"
	"os"

	"github.com/go-ldap/ldap/v3"
)

// mustEnv returns a setting from the environment, or stops the program if it's missing.
func mustEnv(key string) string {
	v := os.Getenv(key)
	if v == "" {
		log.Fatalf("missing required setting %s", key)
	}
	return v
}

func main() {
	url := mustEnv("LDAP_URL")
	serverName := mustEnv("LDAP_SERVER_NAME")
	caFile := mustEnv("LDAP_CA_FILE")
	bindUser := mustEnv("LDAP_BIND_USER")
	bindPass := mustEnv("LDAP_BIND_PASSWORD")

	// Trust only this domain's CA, not the public CAs the system trusts.
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		log.Fatalf("read CA file: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		log.Fatal("CA file holds no usable certificate")
	}

	tlsConf := &tls.Config{
		RootCAs:    pool,
		ServerName: serverName, // check the cert against this name, not 127.0.0.1
		MinVersion: tls.VersionTLS12,
	}

	conn, err := ldap.DialURL(url, ldap.DialWithTLSConfig(tlsConf))
	if err != nil {
		log.Fatalf("connect: %v", err)
	}
	defer conn.Close() // close the connection when main() ends
	fmt.Println("TLS connection OK, certificate verified")

	if err := conn.Bind(bindUser, bindPass); err != nil {
		log.Fatalf("bind as %s: %v", bindUser, err)
	}
	fmt.Printf("Bound as %s\n", bindUser)

	// Ask AD which account this connection is logged in as.
	who, err := conn.WhoAmI(nil)
	if err != nil {
		log.Fatalf("whoami: %v", err)
	}
	fmt.Printf("AD says this connection is: %s\n", who.AuthzID)
}
