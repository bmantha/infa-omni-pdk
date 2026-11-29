// Persona demo front end. No dependencies (Node >= 20).
//
// For each persona the SERVER logs in to Keycloak (password grant, dummy demo realm), calls the
// Flex Gateway's MCP route with the resulting JWT, and returns the records the gateway let through.
// Tokens never reach the browser. All endpoints/credentials come from env:
//   GATEWAY_URL   https://<gateway>/hc/sobject-all/
//   KC_TOKEN_URL  https://<keycloak>/realms/<realm>/protocol/openid-connect/token
//   KC_CLIENT (clinic-app)  KC_PASSWORD (demo1234)  PORT (3000)
//   PERSONAS      JSON, default [{"id":"gina","name":"Gina","role":"Analyst","blurb":"Works with patient trends. Not cleared to see personal health data."},{"id":"bob","name":"Bob","role":"Regulator","blurb":"Regulatory reporting. Cleared to see everything."}]
const http = require("http"), fs = require("fs"), path = require("path");
const { GATEWAY_URL, KC_TOKEN_URL } = process.env;
if (!GATEWAY_URL || !KC_TOKEN_URL) { console.error("set GATEWAY_URL and KC_TOKEN_URL"); process.exit(1); }
const KC_CLIENT = process.env.KC_CLIENT || "clinic-app", KC_PASSWORD = process.env.KC_PASSWORD || "demo1234";
const PERSONAS = JSON.parse(process.env.PERSONAS || '[{"id":"gina","name":"Gina","role":"Analyst","blurb":"Works with patient trends. Not cleared to see personal health data."},{"id":"bob","name":"Bob","role":"Regulator","blurb":"Regulatory reporting. Cleared to see everything."}]');
const QUERY = process.env.QUERY || "SELECT Name, Attentis_SSN__pc, PersonBirthdate, Patient_ID__c, Visit_Reason__c FROM Account WHERE Appointment_Date__c != null AND Visit_Reason__c != null LIMIT 3";
const MCP = { "Content-Type": "application/json", Accept: "application/json, text/event-stream" };

const claims = (jwt) => { try { return JSON.parse(Buffer.from(jwt.split(".")[1], "base64url")); } catch { return {}; } };
async function mcp(headers, body) {
  const r = await fetch(GATEWAY_URL, { method: "POST", headers, body: JSON.stringify(body) });
  const text = await r.text();
  let json; try { json = JSON.parse(text); } catch { json = null; }
  if (!json) { // SSE framing: take the last data: line
    const line = text.split("\n").filter((l) => l.startsWith("data:")).pop();
    try { json = JSON.parse(line.slice(5)); } catch { json = null; }
  }
  return { r, json, text };
}
async function run(persona, forged) {
  const out = { persona: persona || "none" };
  const headers = { ...MCP };
  if (persona && persona !== "none") {
    const tr = await fetch(KC_TOKEN_URL, { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ grant_type: "password", client_id: KC_CLIENT, username: persona, password: KC_PASSWORD }) });
    const t = await tr.json();
    if (!t.access_token) return { ...out, error: "Keycloak login failed" };
    headers.Authorization = "Bearer " + t.access_token;
    const c = claims(t.access_token);
    out.token = { groups: c.groups || [], idmc_groups: c.idmc_groups || [], aud: c.aud };
  }
  if (forged) { headers["x-dam-user-groups"] = forged; out.forgedHeader = forged; }
  const init = await mcp(headers, { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "clinic-demo", version: "1" } } });
  out.initStatus = init.r.status;
  const sid = init.r.headers.get("mcp-session-id");
  if (!sid) { out.error = (init.json && init.json.error) || init.text.slice(0, 200); return out; }
  headers["mcp-session-id"] = sid;
  const q = await mcp(headers, { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "soqlQuery", arguments: { q: QUERY } } });
  out.status = q.r.status;
  out.gate = q.r.headers.get("x-classification-gate-status");
  out.protections = (q.r.headers.get("x-dam-protections") || "").split(/,(?=[A-Za-z_]+=)/).filter(Boolean);
  if (q.json && q.json.error) out.error = q.json.error.message || JSON.stringify(q.json.error);
  else out.records = ((q.json && q.json.result && q.json.result.structuredContent && q.json.result.structuredContent.records) || []).map(({ attributes, ...r }) => r);
  return out;
}

const index = fs.readFileSync(path.join(__dirname, "index.html"), "utf8");
const governance = fs.readFileSync(path.join(__dirname, "governance.json"), "utf8");
http.createServer(async (req, res) => {
  const u = new URL(req.url, "http://x");
  const send = (code, type, body) => { res.writeHead(code, { "Content-Type": type, "Cache-Control": "no-store" }); res.end(body); };
  try {
    if (u.pathname === "/api/personas") return send(200, "application/json", JSON.stringify({ personas: PERSONAS, query: QUERY }));
    if (u.pathname === "/api/governance") return send(200, "application/json", governance);
    if (u.pathname === "/api/query") {
      const p = u.searchParams.get("persona");
      if (p && p !== "none" && !PERSONAS.some((x) => x.id === p)) return send(400, "application/json", '{"error":"unknown persona"}');
      return send(200, "application/json", JSON.stringify(await run(p, u.searchParams.get("forged"))));
    }
    return send(200, "text/html; charset=utf-8", index);
  } catch (e) { send(500, "application/json", JSON.stringify({ error: String(e.message || e) })); }
}).listen(process.env.PORT || 3000, () => console.log("clinic demo on :" + (process.env.PORT || 3000)));
