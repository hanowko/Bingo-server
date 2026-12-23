const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const { sessionClaims } = require("../session-binding");

function loginWith(rows) {
  const handlers = {}, output = {};
  const stubs = {
    express: {Router: () => ({post: (name, ...fn) => handlers[name] = fn.at(-1)})},
    bcryptjs: {compare: async (pass, hash) => hash === pass},
    crypto: require("node:crypto"),
  };
  vm.runInNewContext(fs.readFileSync(path.join(__dirname, "../auth.js"), "utf8"), {
    require: name => stubs[name], module: output, Buffer,
  });
  const pool = {
    async execute(sql, params) {
      assert.match(sql, /WHERE email = \? LIMIT 2/);
      assert.equal(params.length, 1);
      const found = rows.filter(row => row.email === params[0]);
      return [found.map(row => ({...row, matched_identifier: row.matched ?? row.email}))];
    },
  };
  output.exports.createAuthRouter(pool, "", sessionClaims);
  return (identifier, password) => handlers["/login"]({body:{identifier, password}},
    {status() {return this;}, json: x => x}, err => {throw err;});
}

test("two simultaneous email sign-ins retain their own accounts after a password reset", async () => {
  const a = {id: 1, username: "one", email: "one@example.org", auth_version: 1, password_hash: "new", account_uid:"a".repeat(32)};
  const b = {id: 2, username: "two", email: "two@example.org", auth_version: 0, password_hash: "other", account_uid:"b".repeat(32)};
  const login = loginWith([a,b]);
  const [first, second] = await Promise.all([login("ONE@example.org","new"),login(b.email,"other")]);
  assert.equal(first.user.id, 1);
  assert.equal(first.token.accountUid, a.account_uid);
  assert.equal(first.token.authVersion, 1);
  assert.equal(second.user.id, 2);
  assert.equal(second.token.accountUid, b.account_uid);
  assert.equal((await login(a.email,"other")).error,"INVALID_CREDENTIALS");
  for (const ambiguous of [[a, a], [{...a, matched:b.email}]]) {
    assert.equal((await loginWith(ambiguous)(a.email,"new")).error,"INVALID_CREDENTIALS");
  }
});
