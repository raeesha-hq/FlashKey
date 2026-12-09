"use strict";

const http = require("node:http");

try {
  const fs = require("node:fs"), path = require("node:path");
  const envPath = path.join(__dirname, ".env");
  if (fs.existsSync(envPath)) {
    for (const line of fs.readFileSync(envPath, "utf8").split(/\r?\n/)) {
      const m = line.match(/^\s*([A-Za-z0-9_]+)\s*=\s*(.*?)\s*$/);
      if (m && m[1] && !line.trim().startsWith("#") && !(m[1] in process.env)) {
        process.env[m[1]] = m[2].replace(/^(['"])(.*)\1$/, "$2");
      }
    }
  }
} catch {}

const handler = require("./api/_handler.js");

const PORT = process.env.PORT || 8787;

http
  .createServer((req, res) => {
    Promise.resolve(handler(req, res)).catch((e) => {
      console.error(e);
      if (!res.headersSent) { res.writeHead(500, { "Content-Type": "application/json" }); res.end('{"error":"server error"}'); }
    });
  })
  .listen(PORT, () => {
    const db = process.env.TURSO_DATABASE_URL ? "Turso (" + process.env.TURSO_DATABASE_URL + ")" : "local file ./data/flashkey.db";
    console.log("FlashKey → http://localhost:" + PORT);
    console.log("Database: " + db);
    console.log("AI features: " + (process.env.GEMINI_API_KEY ? "on (" + (process.env.GEMINI_MODEL || "gemini-flash-latest") + ")" : "off (set GEMINI_API_KEY)"));
  });
