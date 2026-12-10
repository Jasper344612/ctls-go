package nginx

import "ctls/profile"

const V130OpenSSL35ID = "nginx/1.30-openssl3.5"

// V130OpenSSL35 returns a fresh TLS profile for Nginx 1.30.9 / OpenSSL 3.5.10.
func V130OpenSSL35() *profile.TLSServerProfile { return common() }

func init() { register(V130OpenSSL35ID, "nginx/1.30.9") }
