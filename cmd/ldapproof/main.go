// Command ldapproof proves the AD side of the accounts app works over LDAPS:
// create a disabled guest, set a password, enable it with an expiry,
// add it to the guest group, then log in as that guest.
package main

import (
	"fmt"
	"log"
	"os"
	"time"

	"github.com/devinhaase/dhaaselab-accounts/internal/ad"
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
	cfg := ad.Config{
		URL:          mustEnv("LDAP_URL"),
		ServerName:   mustEnv("LDAP_SERVER_NAME"),
		CAFile:       mustEnv("LDAP_CA_FILE"),
		BindUser:     mustEnv("LDAP_BIND_USER"),
		BindPassword: mustEnv("LDAP_BIND_PASSWORD"),
	}
	ou := mustEnv("LDAP_GUEST_OU")
	group := mustEnv("LDAP_GUEST_GROUP")
	upnSuffix := mustEnv("LDAP_UPN_SUFFIX")
	const username = "proof-guest"

	conn, err := ad.Dial(cfg)
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()
	fmt.Println("1. Connected and bound as", cfg.BindUser)

	dn := ad.UserDN(username, ou)
	if err := ad.DeleteUser(conn, dn); err != nil {
		log.Fatal(err)
	}
	fmt.Println("2. Removed any old", username)

	if _, err := ad.CreateDisabledUser(conn, ou, username, upnSuffix, "Proof Guest"); err != nil {
		log.Fatal(err)
	}
	fmt.Println("3. Created", dn, "(disabled, random password)")

	newPass, err := ad.RandomPassword()
	if err != nil {
		log.Fatal(err)
	}
	if err := ad.SetPassword(conn, dn, newPass); err != nil {
		log.Fatal(err)
	}
	fmt.Println("4. Set a new password")

	expires := time.Now().Add(30 * 24 * time.Hour)
	if err := ad.Enable(conn, dn, expires); err != nil {
		log.Fatal(err)
	}
	fmt.Println("5. Enabled, expires", expires.Format("2006-01-02"))

	if err := ad.AddToGroup(conn, group, dn); err != nil {
		log.Fatal(err)
	}
	fmt.Println("6. Added to", group)

	// Log in as the new guest to prove the account really works.
	guest := cfg
	guest.BindUser = username + "@" + upnSuffix
	guest.BindPassword = newPass
	guestConn, err := ad.Dial(guest)
	if err != nil {
		log.Fatal(err)
	}
	guestConn.Close()
	fmt.Println("7. Logged in as", guest.BindUser)
}
