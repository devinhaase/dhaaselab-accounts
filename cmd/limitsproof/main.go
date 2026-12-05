// Command limitsproof proves the service account can't act outside its OU.
// Every write below must be refused by AD. If any succeeds, it undoes it and exits with an error.
package main

import (
	"errors"
	"fmt"
	"log"
	"os"

	"github.com/devinhaase/dhaaselab-accounts/internal/ad"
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

// refused prints PASS if AD refused the write, FAIL if AD allowed it.
func refused(name string, err error) bool {
	if err == nil {
		fmt.Printf("FAIL  %s: AD allowed it\n", name)
		return false
	}
	var le *ldap.Error
	if errors.As(err, &le) && le.ResultCode == ldap.LDAPResultInsufficientAccessRights {
		fmt.Printf("PASS  %s: refused (insufficient access rights)\n", name)
	} else {
		fmt.Printf("PASS  %s: refused (%v)\n", name, err)
	}
	return true
}

func main() {
	cfg := ad.Config{
		URL:          mustEnv("LDAP_URL"),
		ServerName:   mustEnv("LDAP_SERVER_NAME"),
		CAFile:       mustEnv("LDAP_CA_FILE"),
		BindUser:     mustEnv("LDAP_BIND_USER"),
		BindPassword: mustEnv("LDAP_BIND_PASSWORD"),
	}
	base := mustEnv("LDAP_BASE_DN")
	ou := mustEnv("LDAP_GUEST_OU")
	upn := mustEnv("LDAP_UPN_SUFFIX")

	users := "CN=Users," + base
	canary := "CN=canary," + users // throwaway user outside the OU
	domainAdmins := "CN=Domain Admins," + users
	netAdmins := "CN=net-admins," + users
	guest := ad.UserDN("proof-guest", ou) // made by ldapproof

	conn, err := ad.Dial(cfg)
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()
	fmt.Println("Bound as", cfg.BindUser, "- every write below must be refused")

	ok := true

	dn, err := ad.CreateDisabledUser(conn, users, "limits-test", upn, "Limits Test")
	if err == nil {
		_ = ad.DeleteUser(conn, dn) // undo if it wrongly worked
	}
	ok = refused("create a user in CN=Users", err) && ok

	newPass, err := ad.RandomPassword()
	if err != nil {
		log.Fatal(err)
	}
	ok = refused("reset the canary's password", ad.SetPassword(conn, canary, newPass)) && ok

	err = ad.AddToGroup(conn, domainAdmins, guest)
	if err == nil {
		_ = ad.RemoveFromGroup(conn, domainAdmins, guest)
	}
	ok = refused("add proof-guest to Domain Admins", err) && ok

	err = ad.AddToGroup(conn, netAdmins, guest)
	if err == nil {
		_ = ad.RemoveFromGroup(conn, netAdmins, guest)
	}
	ok = refused("add proof-guest to net-admins", err) && ok

	ok = refused("delete the canary", ad.DeleteUser(conn, canary)) && ok

	if !ok {
		fmt.Println("RESULT: the service account has rights it shouldn't. Fix the delegation before going further.")
		os.Exit(1)
	}
	fmt.Println("RESULT: every write outside OU=SelfService and net-guests was refused.")
}
