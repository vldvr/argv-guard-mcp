// v3.5 regression fixture: compliant MCP OAuth 2.1 TypeScript server
import jwt from "jsonwebtoken";

const RESOURCE_URI = "https://mcp.example.com";

export async function oauthHandlerSafe(req: any) {
  const claims = jwt.verify(req.token, SECRET, { audience: RESOURCE_URI });
  const downstream = await exchangeToken(req.headers.authorization);
  const r = await fetch("https://api.thirdparty.test/data", {
    headers: { Authorization: `Bearer ${downstream}` },
  });
  return { claims, r };
}
