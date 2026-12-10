package nginx

import "ctls/profile"

const V131OpenSSL35ID = "nginx/1.31-openssl3.5"

// V131OpenSSL35 returns the shared Nginx / OpenSSL 3.5 TLS profile.
func V131OpenSSL35() *profile.TLSServerProfile { return common() }

func init() { register(V131OpenSSL35ID, "nginx/1.31.10") }
