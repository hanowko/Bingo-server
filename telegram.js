"use strict";

const https = require("node:https");
const fs = require("node:fs");

function failure(message = "TELEGRAM_DELIVERY_FAILED", status = 502) {
  return Object.assign(new Error(message), { status });
}

async function sendCode(phone, code, purpose, env = process.env, request = https.request) {
  const secret = env.TELEGRAM_BRIDGE_SECRET?.trim();
  let url, ca;
  try {
    url = new URL(env.TELEGRAM_BRIDGE_URL);
    if (url.protocol !== "https:" || url.username || url.password || !secret || secret.length < 32) {
      throw new Error();
    }
    url = new URL("/internal/send-code", url);
    if (env.TELEGRAM_BRIDGE_CA) ca = fs.readFileSync(env.TELEGRAM_BRIDGE_CA);
  } catch {
    throw failure("TELEGRAM_DELIVERY_NOT_CONFIGURED", 503);
  }

  const body = JSON.stringify({ phone, code, purpose });
  return new Promise((resolve, reject) => {
    const req = request(url, {
      method: "POST",
      ca,
      rejectUnauthorized: true,
      signal: AbortSignal.timeout(15000),
      headers: {
        Authorization: "Bearer " + secret,
        "Content-Type": "application/json",
        "Content-Length": Buffer.byteLength(body),
      },
    }, res => {
      let data = "";
      res.setEncoding("utf8");
      res.on("error", () => reject(failure()));
      res.on("data", chunk => {
        data += chunk;
        if (data.length > 4096) {
          reject(failure());
          res.destroy();
        }
      });
      res.on("end", () => {
        let reply;
        try {
          reply = JSON.parse(data);
        } catch {
          return reject(failure());
        }
        if (res.statusCode === 200 && reply?.ok === true) return resolve();
        if (res.statusCode === 404 && reply?.error === "TELEGRAM_ACCOUNT_NOT_LINKED") {
          return reject(failure("TELEGRAM_ACCOUNT_NOT_LINKED", 409));
        }
        reject(failure());
      });
    });
    req.on("error", () => reject(failure()));
    req.end(body);
  });
}

module.exports = { sendCode };
