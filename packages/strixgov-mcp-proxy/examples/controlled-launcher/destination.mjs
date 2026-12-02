// Synthetic GitHub-shaped destination. Logs EVERY request independently of any proxy.
import http from "node:http"; import fs from "node:fs";
const [port, log] = process.argv.slice(2); const execTok = process.env.DEST_EXEC, obsTok = process.env.DEST_OBS;
const branches = new Set(["main"]);
http.createServer((req, res) => {
  let body = ""; req.on("data", d => body += d); req.on("end", () => {
    const auth = (req.headers.authorization || "").replace(/^Bearer /, "");
    const role = auth === execTok ? "executor" : auth === obsTok ? "observer" : auth ? "unknown-token" : "none";
    let status = 401, out = { error: "unauthorized" };
    if (req.method === "POST" && req.url === "/repos/synthetic/fixture/git/refs" && role === "executor") {
      const ref = JSON.parse(body || "{}").ref; branches.add(ref); status = 201; out = { created: ref };
    } else if (req.method === "GET" && req.url === "/repos/synthetic/fixture/branches" && (role === "observer" || role === "executor")) {
      status = 200; out = { branches: [...branches] };
    } else if (role !== "none" && role !== "unknown-token") { status = 403; out = { error: "role not permitted" }; }
    fs.appendFileSync(log, JSON.stringify({ t: new Date().toISOString(), method: req.method, url: req.url, role, status, body: body.slice(0, 200) }) + "\n");
    res.writeHead(status, { "content-type": "application/json" }); res.end(JSON.stringify(out));
  });
}).listen(+port, "127.0.0.1");
