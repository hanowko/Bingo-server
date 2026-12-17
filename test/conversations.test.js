const test = require("node:test");
const assert = require("node:assert/strict");
const query = require("../conversations");

// SQLite is available in recent Node releases. Production uses MariaDB.
let DatabaseSync;
try {
  ({ DatabaseSync } = require("node:sqlite"));
} catch (error) {
  if (error.code !== "ERR_UNKNOWN_BUILTIN_MODULE") throw error;
}

test("unread counts exclude own messages and respect each reader's cursor",
  { skip: !DatabaseSync }, (t) => {
    const db = new DatabaseSync(":memory:");
    t.after(() => db.close());
    db.exec(`
      CREATE TABLE conversations(id, created_at);
      CREATE TABLE conversation_members(conversation_id, user_id);
      CREATE TABLE messages(id, conversation_id, sender_id, body, created_at);
      CREATE TABLE users(id, username, display_name, avatar_url);
      CREATE TABLE chat_reads(chat, reader, last_id);
      CREATE TABLE chat_aliases(old_id);
      INSERT INTO conversations VALUES (1, 0), (2, 0), (3, 0);
      INSERT INTO conversation_members VALUES (1, 7), (1, 8), (2, 7), (2, 9), (3, 7);
      INSERT INTO chat_aliases VALUES (3);
      INSERT INTO messages VALUES
        (1, 1, 8, 'first', 1), (2, 1, 7, 'reply', 2), (3, 1, 8, 'last', 3);
    `);
    const chats = db.prepare(query);
    const counts = (id) => chats.all(id).map((row) => row.unreadCount);
    assert.deepEqual(counts(7), [2, 0]);
    assert.deepEqual(counts(8), [1]);
    db.exec("INSERT INTO chat_reads VALUES (1, 7, 1)");
    assert.deepEqual(counts(7), [1, 0]);
    db.exec("UPDATE chat_reads SET last_id=3");
    assert.deepEqual(counts(7), [0, 0]);
    assert.deepEqual(counts(8), [1]);
  });
