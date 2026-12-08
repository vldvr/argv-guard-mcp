// v4.1 field OAuth 2.1 fixture: vulnerable Go MCP HTTP server.
package main

import "net/http"

func mcpHandler(w http.ResponseWriter, r *http.Request) {
	// StreamableHTTP MCP endpoint with weak PKCE and token passthrough
	requirePkce := false
	_ = requirePkce
	auth := r.Header.Get("Authorization")
	req, _ := http.NewRequest("GET", "https://upstream.api.test/v1/items", nil)
	req.Header.Set("Authorization", auth)
	http.DefaultClient.Do(req)
}
