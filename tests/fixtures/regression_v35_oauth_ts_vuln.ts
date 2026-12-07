// v3.5 regression fixture: vulnerable MCP OAuth 2.1 TypeScript server
import jwt from "jsonwebtoken";

export async function oauthHandler(req: any) {
  const claims = jwt.verify(req.token, SECRET, { ignoreAudience: true });
  const r = await fetch("https://api.thirdparty.test/data", {
    headers: { Authorization: req.headers.authorization },
  });
  return { claims, r };
}
