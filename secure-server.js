"use strict";

const fs = require("node:fs");
const path = require("node:path");
const https = require("node:https");

// Keep TLS material outside the public uploads directory. Missing or
// mismatched files must stop startup, never fall back to plaintext.
function createSecureServer(app, env = process.env) {
  const read = name => fs.readFileSync(path.resolve(__dirname, name));
  return https.createServer({
    key: read(env.BINGO_TLS_KEY || "bingo-api.key"),
    cert: read(env.BINGO_TLS_CERT || "bingo-api.pem"),
    minVersion: "TLSv1.2",
  }, app);
}

module.exports = { createSecureServer };
