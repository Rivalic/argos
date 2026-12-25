import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const root = dirname(fileURLToPath(import.meta.url));
const port = Number(process.argv[2] || 4173);
if (!Number.isInteger(port) || port < 1024 || port > 65535) {
  console.error("Use a port number from 1024 to 65535.");
  process.exit(1);
}
const files = new Map([
  ["/", ["index.html", "text/html; charset=utf-8"]],
  ["/index.html", ["index.html", "text/html; charset=utf-8"]],
  ["/styles.css", ["styles.css", "text/css; charset=utf-8"]],
  ["/app.mjs", ["app.mjs", "text/javascript; charset=utf-8"]],
  ["/engine.mjs", ["engine.mjs", "text/javascript; charset=utf-8"]],
  ["/sample.mjs", ["sample.mjs", "text/javascript; charset=utf-8"]],
  ["/assets/argos-symbol.svg", ["assets/argos-symbol.svg", "image/svg+xml"]],
  ["/assets/argos-banner.svg", ["assets/argos-banner.svg", "image/svg+xml"]],
  ["/favicon.ico", ["assets/argos-symbol.svg", "image/svg+xml"]]
]);
const server = createServer(async (req, res) => {
  // Never accept imported data, JSON bodies, remote callbacks or arbitrary files.
  res.setHeader("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'none'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'");
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Cross-Origin-Resource-Policy", "same-origin");
  // Loopback binding alone is not an origin boundary. Accept exactly one Host
  // header matching the advertised canonical numeric address and bound port.
  // Check before method/path dispatch, including requests from other origins.
  const hosts = req.headersDistinct.host;
  if (!hosts || hosts.length !== 1 || hosts[0] !== "127.0.0.1:" + port) {
    res.writeHead(421, { "Content-Type": "text/plain; charset=utf-8" });
    res.end("Use the advertised numeric loopback address."); return;
  }
  if (req.method !== "GET" && req.method !== "HEAD") {
    res.writeHead(405, { Allow: "GET, HEAD", "Content-Type": "text/plain; charset=utf-8" });
    res.end("Method not allowed."); return;
  }
  let path;
  // Exact request paths only; no path traversal, query logging or automatic directory listing.
  try { path = new URL(req.url, "http://127.0.0.1").pathname; }
  catch { res.writeHead(400); res.end("Bad request."); return; }
  const entry = files.get(path);
  if (!entry) { res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" }); res.end("Not found."); return; }
  try {
    const body = await readFile(join(root, entry[0]));
    res.writeHead(200, { "Content-Type": entry[1], "Content-Length": body.length });
    res.end(req.method === "HEAD" ? undefined : body);
  } catch {
    res.writeHead(500, { "Content-Type": "text/plain; charset=utf-8" });
    res.end("Application file unavailable.");
  }
});
server.on("error", error => {
  console.error(error.code === "EADDRINUSE" ? "Port already in use: choose a different port." : "Local server could not start.");
  process.exitCode = 1;
});
server.listen(port, "127.0.0.1", () => console.log("ARGOS is ready at http://127.0.0.1:" + port));