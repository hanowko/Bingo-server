const { test } = require("node:test");
const assert = require("node:assert/strict");
const { sessionClaims, matchesAccount } = require("../session-binding");

const first = {id: 1, accountUid: "a".repeat(32), username: "first", authVersion: 0};
const second = {id: 1, accountUid: "b".repeat(32), username: "second", authVersion: 0};

test("a reused ID must never transfer an old session to the new account", () => {
  const old = sessionClaims(first);
  assert.equal(matchesAccount(old, first), true);
  assert.equal(matchesAccount(old, second), false);
  assert.equal(matchesAccount(old, {...second, username: first.username}), false);
  assert.equal(matchesAccount(sessionClaims(second), first), false);
});

test("reject legacy sessions, wrong token type, missing user and outdated session version", () => {
  const valid = sessionClaims(first);
  for (const invalid of [
    {id: 1, username: "first", authVersion: 0},
    {...valid, typ: "verified_contact"}, {...valid, accountUid: undefined},
    {...valid, id: 2}, {...valid, authVersion: undefined}
  ]) assert.equal(matchesAccount(invalid, first), false);
  assert.equal(matchesAccount(valid, null), false);
  assert.equal(matchesAccount(valid, {...first, authVersion: 1}), false);
  assert.equal(matchesAccount(valid, {...first, username: "renamed"}), true);
  assert.throws(() => sessionClaims({...first, accountUid: null}));
});
