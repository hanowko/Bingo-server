// Schema extensions are applied before the HTTP listener starts.
async function install(db) {
  const schema = {
    follows:
      "viewer BIGINT UNSIGNED, target BIGINT UNSIGNED, PRIMARY KEY(viewer,target), INDEX(target)",
    posts:
      "id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY, author BIGINT UNSIGNED NOT NULL, body TEXT NOT NULL, created TIMESTAMP DEFAULT CURRENT_TIMESTAMP, INDEX(author,id)",
    comments:
      "id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY, post BIGINT UNSIGNED NOT NULL, author BIGINT UNSIGNED NOT NULL, body TEXT NOT NULL, INDEX(post,id), FOREIGN KEY(post) REFERENCES posts(id) ON DELETE CASCADE",
    reactions:
      "user_id BIGINT UNSIGNED, post BIGINT UNSIGNED, kind ENUM('like','save','hide'), PRIMARY KEY(user_id,post,kind), INDEX(post,kind), FOREIGN KEY(post) REFERENCES posts(id) ON DELETE CASCADE",
    communities:
      "id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY, owner BIGINT UNSIGNED NOT NULL, name VARCHAR(120) NOT NULL, description TEXT NOT NULL, kind ENUM('group','channel') NOT NULL",
    subscriptions:
      "user_id BIGINT UNSIGNED, community BIGINT UNSIGNED, PRIMARY KEY(user_id,community), INDEX(community), FOREIGN KEY(community) REFERENCES communities(id) ON DELETE CASCADE",
    direct_pairs:
      "lo BIGINT UNSIGNED, hi BIGINT UNSIGNED, chat BIGINT UNSIGNED NOT NULL UNIQUE, PRIMARY KEY(lo,hi), FOREIGN KEY(chat) REFERENCES conversations(id) ON DELETE CASCADE",
    chat_aliases:
      "old_id BIGINT UNSIGNED PRIMARY KEY, chat BIGINT UNSIGNED NOT NULL",
    chat_reads:
      "chat BIGINT UNSIGNED, reader BIGINT UNSIGNED, last_id BIGINT UNSIGNED NOT NULL, PRIMARY KEY(chat,reader)",
    bingo_migrations: "name VARCHAR(80) PRIMARY KEY",
  };
  for (const [name, columns] of Object.entries(schema)) {
    await db.query(
      "CREATE TABLE IF NOT EXISTS " +
        name +
        " (" +
        columns +
        ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci",
    );
  }
  await db.query(
    "ALTER TABLE messages ADD COLUMN IF NOT EXISTS client_key VARCHAR(64) NULL, ADD COLUMN IF NOT EXISTS reply_to BIGINT UNSIGNED NULL, ADD UNIQUE INDEX IF NOT EXISTS uq_sender_key (sender_id,client_key)",
  );
  // Populate the unique mapping once. Keep old conversation IDs as aliases.
  const conn = await db.getConnection();
  try {
    await conn.beginTransaction();
    const [insert] = await conn.query(
      "INSERT IGNORE INTO bingo_migrations VALUES ('private_pairs_v1')",
    );
    if (insert.affectedRows) {
      const [pairs] = await conn.query(
        "SELECT conversation_id AS id, MIN(user_id) AS lo, MAX(user_id) AS hi FROM conversation_members GROUP BY conversation_id HAVING COUNT(*)=2 ORDER BY conversation_id",
      );
      const first = new Map();
      for (const { id, lo, hi } of pairs) {
        const key = lo + ":" + hi;
        if (!first.has(key)) {
          await conn.execute("INSERT INTO direct_pairs VALUES (?,?,?)", [
            lo,
            hi,
            id,
          ]);
          first.set(key, id);
        } else {
          await conn.execute(
            "UPDATE messages SET conversation_id=? WHERE conversation_id=?",
            [first.get(key), id],
          );
          await conn.execute("INSERT INTO chat_aliases VALUES (?,?)", [
            id,
            first.get(key),
          ]);
        }
      }
    }
    await conn.commit();
  } catch (e) {
    await conn.rollback();
    throw e;
  } finally {
    conn.release();
  }
}

async function stats(db, id, viewer) {
  const [[row]] = await db.execute(
    `SELECT
    (SELECT COUNT(*) FROM follows WHERE target=?) followers,
    (SELECT COUNT(*) FROM follows WHERE viewer=?) following,
    (SELECT COUNT(*) FROM posts WHERE author=?) publications,
    EXISTS(SELECT 1 FROM follows WHERE viewer=? AND target=?) subscribed`,
    [id, id, id, viewer, id],
  );
  return {
    ...row,
    subscribed: !!row.subscribed,
    own: Number(id) === Number(viewer),
  };
}

function mount(app, db, auth) {
  const route = (method, path, fn) =>
    app[method]("/api/" + path, auth, async (req, res, next) => {
      try {
        const id = Number(req.params.id);
        if (req.params.id && (!Number.isSafeInteger(id) || id <= 0))
          return res.status(400).json({ error: "INVALID_ID" });
        const data = await fn(
          req.user.id,
          id,
          req.body || {},
          req.query,
          req.params,
        );
        if (!data) return res.status(400).json({ error: "INVALID_DATA" });
        res.json(data);
      } catch (e) {
        next(e);
      }
    });
  const clean = (v) => (typeof v === "string" ? v.trim() : "");
  const exists = async (table, id) =>
    (await db.execute("SELECT id FROM " + table + " WHERE id=?", [id]))[0]
      .length;
  route("put", "users/:id/follow", async (u, id, { enabled }) => {
    if (
      u === id ||
      typeof enabled !== "boolean" ||
      !(await exists("users", id))
    )
      return;
    await db.execute(
      enabled
        ? "INSERT IGNORE INTO follows VALUES (?,?)"
        : "DELETE FROM follows WHERE viewer=? AND target=?",
      [u, id],
    );
    return stats(db, id, u);
  });
  route("get", "posts", async (u, _, body, q) => {
    const cursor = Number(q.before || Number.MAX_SAFE_INTEGER);
    if (!Number.isSafeInteger(cursor)) return;
    const author = Number(q.author || 0);
    if (!Number.isSafeInteger(author)) return;
    const saved = q.scope === "saved";
    const following = q.scope === "following";
    const popular = q.scope === "popular";
    const rank = Number(q.beforeLikes ?? Number.MAX_SAFE_INTEGER);
    if (!Number.isSafeInteger(rank) || rank < 0) return;
    const [posts] = await db.execute(
      `SELECT p.id,p.body,p.created,p.author,u.display_name AS name,u.avatar_url AS avatar,
      EXISTS(SELECT 1 FROM follows WHERE viewer=? AND target=p.author) AS subscribed,
      EXISTS(SELECT 1 FROM reactions WHERE user_id=? AND post=p.id AND kind='like') AS liked,
      EXISTS(SELECT 1 FROM reactions WHERE user_id=? AND post=p.id AND kind='save') AS saved,
      (SELECT COUNT(*) FROM reactions WHERE post=p.id AND kind='like') AS likes,
      (SELECT COUNT(*) FROM comments WHERE post=p.id) AS comments
      FROM posts p JOIN users u ON u.id=p.author
      WHERE (?=0 OR p.author=?) AND NOT EXISTS
      (SELECT 1 FROM reactions WHERE user_id=? AND post=p.id AND kind='hide')
      ${saved ? "AND EXISTS (SELECT 1 FROM reactions WHERE user_id=? AND post=p.id AND kind='save')" : ""}
      ${following ? "AND EXISTS (SELECT 1 FROM follows WHERE viewer=? AND target=p.author)" : ""}
      ${popular ? "HAVING likes < ? OR (likes = ? AND p.id < ?) ORDER BY likes DESC, p.id DESC" : "AND p.id < ? ORDER BY p.id DESC"}
      LIMIT 50`,
      [
        u,
        u,
        u,
        author,
        author,
        u,
        ...(saved ? [u] : []),
        ...(following ? [u] : []),
        ...(popular ? [rank, rank] : []),
        cursor,
      ],
    );
    return { posts };
  });
  route("post", "posts", async (u, _, b) => {
    const body = clean(b.body);
    if (!body || body.length > 10000) return;
    const [created] = await db.execute(
      "INSERT INTO posts(author,body) VALUES (?,?)",
      [u, body],
    );
    return { id: created.insertId };
  });
  route("put", "posts/:id/:kind", async (u, id, { enabled }, q, { kind }) => {
    if (
      !["like", "save", "hide"].includes(kind) ||
      typeof enabled !== "boolean" ||
      !(await exists("posts", id))
    )
      return;
    await db.execute(
      enabled
        ? "INSERT IGNORE INTO reactions VALUES (?,?,?)"
        : "DELETE FROM reactions WHERE user_id=? AND post=? AND kind=?",
      [u, id, kind],
    );
    return { ok: true };
  });
  route("get", "posts/:id/comments", async (u, id) => {
    const [comments] = await db.execute(
      "SELECT u.display_name AS name,c.body FROM comments c JOIN users u ON u.id=c.author WHERE c.post=? ORDER BY c.id",
      [id],
    );
    return { comments };
  });
  route("post", "posts/:id/comments", async (u, id, b) => {
    const body = clean(b.body);
    if (!body || body.length > 5000 || !(await exists("posts", id))) return;
    await db.execute("INSERT INTO comments(post,author,body) VALUES (?,?,?)", [
      id,
      u,
      body,
    ]);
    return { ok: true };
  });
  route("get", "communities", async (u) => {
    const [communities] = await db.execute(
      `SELECT c.id,c.name,c.description,c.kind,
      (SELECT COUNT(*) FROM subscriptions WHERE community=c.id) members,
      EXISTS(SELECT 1 FROM subscriptions WHERE community=c.id AND user_id=?) joined
      FROM communities c ORDER BY c.id DESC`,
      [u],
    );
    return { communities };
  });
  route("post", "communities", async (u, _, b) => {
    const name = clean(b.name),
      desc = clean(b.description);
    if (
      !name ||
      name.length > 120 ||
      desc.length > 5000 ||
      !["group", "channel"].includes(b.kind)
    )
      return;
    const conn = await db.getConnection();
    try {
      await conn.beginTransaction();
      const [result] = await conn.execute(
        "INSERT INTO communities(owner,name,description,kind) VALUES (?,?,?,?)",
        [u, name, desc, b.kind],
      );
      await conn.execute("INSERT INTO subscriptions VALUES (?,?)", [
        u,
        result.insertId,
      ]);
      await conn.commit();
      return { id: result.insertId };
    } catch (e) {
      await conn.rollback();
      throw e;
    } finally {
      conn.release();
    }
  });
  route("put", "communities/:id/membership", async (u, id, { enabled }) => {
    if (typeof enabled !== "boolean" || !(await exists("communities", id)))
      return;
    await db.execute(
      enabled
        ? "INSERT IGNORE INTO subscriptions VALUES (?,?)"
        : "DELETE FROM subscriptions WHERE user_id=? AND community=?",
      [u, id],
    );
    return { ok: true };
  });
}
module.exports = { install, stats, mount };
