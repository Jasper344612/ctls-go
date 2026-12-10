package chrome

import "ctls/profile"

// Chromium's HTTP/1.1 transaction writes the authority, connection and
// framing fields before the navigation headers. HTTP/2 preserves the
// navigation header order but lowercases field names and appends Priority.
func http1Profile(h2 *profile.H2ClientProfile) *profile.HTTP1ClientProfile {
	wireNames := map[string]string{
		"sec-ch-ua":                 "sec-ch-ua",
		"sec-ch-ua-mobile":          "sec-ch-ua-mobile",
		"sec-ch-ua-platform":        "sec-ch-ua-platform",
		"upgrade-insecure-requests": "Upgrade-Insecure-Requests",
		"user-agent":                "User-Agent",
		"accept":                    "Accept",
		"sec-fetch-site":            "Sec-Fetch-Site",
		"sec-fetch-mode":            "Sec-Fetch-Mode",
		"sec-fetch-user":            "Sec-Fetch-User",
		"sec-fetch-dest":            "Sec-Fetch-Dest",
		"accept-encoding":           "Accept-Encoding",
		"accept-language":           "Accept-Language",
	}
	order := []string{"Host", "Connection", "Content-Length", "Transfer-Encoding"}
	for _, h := range h2.DefaultHeaders {
		if name, ok := wireNames[h.Name]; ok {
			order = append(order, name)
		}
	}
	return &profile.HTTP1ClientProfile{HeaderOrder: order}
}
