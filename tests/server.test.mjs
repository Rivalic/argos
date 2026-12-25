import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:net";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

function freePort() {
  return new Promise((resolve, reject) => {
    const server = createServer();
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const port = server.address().port;
      server.close(() => resolve(port));
    });
  });
}

test("loopback server serves the entry point, not arbitrary files or writes", { timeout: 15000 }, async () => {
  const port = await freePort();
  const child = spawn(process.execPath, [fileURLToPath(new URL("../server.mjs", import.meta.url)), String(port)], {
    stdio: ["ignore", "pipe", "pipe"],
    windowsHide: true
  });
  try {
    await new Promise((resolve, reject) => {
      child.once("error", reject);
      child.once("exit", code => reject(Error("Server exited before testing: " + code)));
      child.stdout.on("data", data => { if (String(data).includes("ARGOS is ready")) resolve(); });
    });
    const url = "http://127.0.0.1:" + port;
    const response = await fetch(url);
    assert.equal(response.status, 200);
    assert.equal(response.headers.get("cache-control"), "no-store");
    assert.match(response.headers.get("content-security-policy"), /connect-src 'none'/);
    assert.match(response.headers.get("content-security-policy"), /form-action 'none'/);
    assert.match(await response.text(), /ARGOS/);
    for (const asset of ["/app.mjs", "/engine.mjs", "/sample.mjs", "/styles.css", "/assets/argos-symbol.svg"]) {
      const result = await fetch(url + asset, {method: "HEAD"});
      assert.equal(result.status, 200, asset);
      assert.equal(await result.text(), "");
    }
    assert.equal((await fetch(url + "/README.md")).status, 404);
    assert.equal((await fetch(url + "/.git/config")).status, 404);
    assert.equal((await fetch(url, {method: "POST", body: "fictional probe"})).status, 405);
  } finally {
    if (child.exitCode === null) {
      child.kill();
      await new Promise(resolve => child.once("exit", resolve));
    }
  }
});