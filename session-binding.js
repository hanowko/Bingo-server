"use strict";

function sessionClaims(user) {
  const { id, username, accountUid, authVersion } = user;
  if (!Number.isSafeInteger(id) || id < 1 ||
      typeof accountUid !== "string" || !/^[0-9a-f]{32}$/.test(accountUid) ||
      !Number.isSafeInteger(authVersion) || authVersion < 0) {
    throw new Error("INVALID_ACCOUNT_BINDING");
  }
  return { typ: "bingo_session_v2", id, username, accountUid, authVersion };
}

function matchesAccount(claims, record) {
  return !!record && claims?.typ === "bingo_session_v2" &&
    Number.isSafeInteger(claims.id) && claims.id > 0 && claims.id === record.id &&
    typeof claims.accountUid === "string" && /^[0-9a-f]{32}$/.test(claims.accountUid) &&
    claims.accountUid === record.accountUid &&
    Number.isSafeInteger(claims.authVersion) && claims.authVersion >= 0 &&
    claims.authVersion === record.authVersion;
}

module.exports = { sessionClaims, matchesAccount };
