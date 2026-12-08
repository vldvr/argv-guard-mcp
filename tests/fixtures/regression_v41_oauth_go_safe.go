// v4.1 field OAuth 2.1 FP control: safe Go MCP HTTP server.
package main

import "net/http"

func mcpSafeHandler(w http.ResponseWriter, r *http.Request) {
	// StreamableHTTP MCP endpoint with token exchange and S256 PKCE
	code_challenge_method := "S256"
	_ = code_challenge_method
	auth := r.Header.Get("Authorization")
	downstream := exchangeToken(auth)
	req, _ := http.NewRequest("GET", "https://upstream.api.test/v1/items", nil)
	req.Header.Set("Authorization", "Bearer "+downstream)
	http.DefaultClient.Do(req)
}
