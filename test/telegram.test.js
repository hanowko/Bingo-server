const test = require("node:test");
const assert = require("node:assert/strict");
const { EventEmitter } = require("node:events");
const { Readable } = require("node:stream");
const { sendCode } = require("../telegram");

const config = {
  TELEGRAM_BRIDGE_URL: "https://bot.example:4069",
  TELEGRAM_BRIDGE_SECRET: "x".repeat(32),
};
function stub(statusCode, body, purpose) {
  return (url, opts, callback) => {
    assert.equal(url.href, "https://bot.example:4069/internal/send-code");
    assert.equal(opts.headers.Authorization, "Bearer " + config.TELEGRAM_BRIDGE_SECRET);
    assert.equal(opts.rejectUnauthorized, true);
    const req = new EventEmitter();
    req.end = data => {
      assert.deepEqual(JSON.parse(data), { phone: "+12025550123", code: "012345", purpose });
      callback(Object.assign(Readable.from([body]), { statusCode }));
    };
    return req;
  };
}
for (const purpose of ["register", "reset"]) {
  test("Telegram delivery: " + purpose, () =>
    sendCode("+12025550123", "012345", purpose, config, stub(200, '{"ok":true}', purpose)));
}
for (const [status, body, error] of [
  [404, '{"error":"TELEGRAM_ACCOUNT_NOT_LINKED"}', "TELEGRAM_ACCOUNT_NOT_LINKED"],
  [200, "bad response", "TELEGRAM_DELIVERY_FAILED"],
  [200, '{"ok":false}', "TELEGRAM_DELIVERY_FAILED"],
  [302, '{"ok":true}', "TELEGRAM_DELIVERY_FAILED"],
]) {
  test("Telegram rejects " + status + " " + body, () =>
    assert.rejects(sendCode("+12025550123", "012345", "register", config,
      stub(status, body, "register")), { message: error }));
}
test("Telegram requires HTTPS", () =>
  assert.rejects(sendCode("", "", "register", { ...config, TELEGRAM_BRIDGE_URL: "http://bot.example" }),
    { status: 503 }));
