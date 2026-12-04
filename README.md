# dhaaselab-accounts

Self-service guest accounts for my homelab. Guests request an account, an admin approves it,
and the guest sets their own password. Accounts live in Samba AD and are created by a
least-privilege service account over LDAPS.

Written in Go. Work in progress.
