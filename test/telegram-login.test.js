const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const path = require("node:path");

function setup() {
  const routes = {}, output = {};
  let delivered, consumed = false, hash;
  const modules = {
    express: {Router: () => ({post: (name, ...handlers) => routes[name] = handlers.at(-1)})},
    crypto: require("node:crypto"),
    "./telegram": {sendCode: async (phone, code, purpose) => {
      assert.equal(purpose, "login");
      delivered = code;
    }},
  };
  vm.runInNewContext(fs.readFileSync(path.join(__dirname, "../auth.js"), "utf8"), {
    require: name => modules[name], module: output, Buffer, process: {env: {OTP_SECRET: "x".repeat(48)}},
  });
  const pool = {
    getConnection: async () => pool,
    beginTransaction() {}, rollback() {}, commit() {}, release() {},
    async execute(sql, params) {
      if (sql.includes("FROM users")) return [[{id: 42, account_uid: "a".repeat(32), auth_version: 2, username: "test"}]];
      if (sql.includes("COUNT(*)")) return [[{total: 0}]];
      if (sql.includes("INSERT INTO auth_verifications")) {
        assert.equal(params[3], "login");
        hash = params[4];
        return [{insertId: 1}];
      }
      if (sql.includes("FOR UPDATE")) {
        assert.match(params[1], /^[a-f0-9]{32}$/);
        assert.equal(params[2], "login");
        return [consumed ? [] : [{id: 1, code_hash: hash, attempts: 0, is_valid: 1}]];
      }
      if (sql.includes("SET verified_at")) consumed = sql.includes("consumed_at = NOW()");
      return [{}];
    }
  };
  output.exports.createAuthRouter(pool, "", user => "session-" + user.authVersion);
  return {
    code: () => delivered,
    run(action, code, contact = "+12025550123") {
      return routes["/login/telegram/" + action]({body:{contact, code}}, {json: x => x}, err => {throw err;});
    }
  };
}

test("login accepts only a phone, issues a session once and rejects reuse", async () => {
  const fixture = setup();
  await assert.rejects(fixture.run("start", null, "example@example.org"), /INVALID_CONTACT/);
  await fixture.run("start");
  const code = fixture.code();
  assert.match(code, /^\d{6}$/);
  await assert.rejects(fixture.run("verify", "123"), /INVALID_CODE/);
  await assert.rejects(fixture.run("verify", code === "000000" ? "111111" : "000000"), /INVALID_CODE/);
  assert.equal((await fixture.run("verify", code)).token, "session-2");
  await assert.rejects(fixture.run("verify", code), /CODE_NOT_FOUND_OR_EXPIRED/);
});
