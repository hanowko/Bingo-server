require("dotenv").config();

const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const jwt = require("jsonwebtoken");
const mysql = require("mysql2/promise");
const { Server } = require("socket.io");
const { createAuthRouter, ensureAuthSchema } = require("./auth");

const social = require("./social");
const app = express();
const server = http.createServer(app);

const PORT = Number(process.env.SERVER_PORT || process.env.PORT || 4053);
const HOST = "0.0.0.0";
const JWT_SECRET = process.env.JWT_SECRET;
const UPLOAD_DIR = path.join(__dirname, "uploads");

// Список ID разработчиков задаётся только на сервере.
const DEVELOPER_USER_IDS = new Set(
  (process.env.DEVELOPER_USER_IDS || "")
    .split(",")
    .map((value) => value.trim())
    .filter((value) => /^\d+$/.test(value)),
);

const DEVELOPER_USERNAMES = new Set(
  (process.env.DEVELOPER_USERNAMES || "")
    .split(",")
    .map((value) => value.trim().toLowerCase())
    .filter(Boolean),
);

const corsOrigins = (process.env.CORS_ORIGINS || "*")
  .split(",")
  .map((origin) => origin.trim())
  .filter(Boolean);

const corsConfig = corsOrigins.includes("*")
  ? { origin: "*" }
  : { origin: corsOrigins };

if (!JWT_SECRET || JWT_SECRET.length < 32) {
  console.error("[Bingo] JWT_SECRET отсутствует или короче 32 символов.");
  process.exit(1);
}

if (
  !process.env.DB_HOST ||
  !process.env.DB_NAME ||
  !process.env.DB_USER ||
  !process.env.DB_PASSWORD ||
  process.env.DB_USER.startsWith("ВПИШИ_") ||
  process.env.DB_PASSWORD.startsWith("ВПИШИ_")
) {
  console.error("[Bingo] Заполни параметры MariaDB в .env.");
  process.exit(1);
}

const trustProxyHops = Number(process.env.TRUST_PROXY_HOPS || 0);

if (!Number.isInteger(trustProxyHops) || trustProxyHops < 0) {
  console.error("[Bingo] TRUST_PROXY_HOPS должен быть целым числом >= 0.");
  process.exit(1);
}

app.set("trust proxy", trustProxyHops);

const pool = mysql.createPool({
  host: process.env.DB_HOST,
  port: Number(process.env.DB_PORT || 3306),
  database: process.env.DB_NAME,
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  waitForConnections: true,
  connectionLimit: Number(process.env.DB_CONNECTION_LIMIT || 5),
  queueLimit: Number(process.env.DB_QUEUE_LIMIT || 250),
  connectTimeout: 10000,
  charset: "utf8mb4",
});

const io = new Server(server, {
  cors: corsConfig,
});

app.use(
  helmet({
    crossOriginResourcePolicy: {
      policy: "cross-origin",
    },
  }),
);

app.use(cors(corsConfig));
app.use(express.json({ limit: "1mb" }));

app.use(
  "/uploads",
  express.static(UPLOAD_DIR, {
    dotfiles: "deny",
    index: false,
    maxAge: "7d",
    immutable: true,
  }),
);

// ============================================================
// DATABASE
// ============================================================

async function initializeDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
      username VARCHAR(32) NOT NULL UNIQUE,
      display_name VARCHAR(64) NOT NULL,
      password_hash VARCHAR(255) NOT NULL,
      bio TEXT NULL,
      avatar_url VARCHAR(512) NULL,
      cover_url VARCHAR(512) NULL,
      created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS conversations (
      id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
      created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS conversation_members (
      conversation_id BIGINT UNSIGNED NOT NULL,
      user_id BIGINT UNSIGNED NOT NULL,
      joined_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,

      PRIMARY KEY (conversation_id, user_id),

      CONSTRAINT fk_cm_conversation
        FOREIGN KEY (conversation_id)
        REFERENCES conversations(id)
        ON DELETE CASCADE,

      CONSTRAINT fk_cm_user
        FOREIGN KEY (user_id)
        REFERENCES users(id)
        ON DELETE CASCADE
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
  `);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS messages (
      id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
      conversation_id BIGINT UNSIGNED NOT NULL,
      sender_id BIGINT UNSIGNED NOT NULL,
      body TEXT NOT NULL,
      created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,

      INDEX idx_messages_conversation_id_id
        (conversation_id, id),

      CONSTRAINT fk_msg_conversation
        FOREIGN KEY (conversation_id)
        REFERENCES conversations(id)
        ON DELETE CASCADE,

      CONSTRAINT fk_msg_sender
        FOREIGN KEY (sender_id)
        REFERENCES users(id)
        ON DELETE CASCADE
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
  `);
}

// Добавляем поля профиля и в уже существующую базу данных.
async function ensureUserProfileSchema() {
  const columns = [
    ["bio", "TEXT NULL"],
    ["avatar_url", "VARCHAR(512) NULL"],
    ["cover_url", "VARCHAR(512) NULL"],
  ];

  for (const [name, definition] of columns) {
    const [found] = await pool.execute(
      `SELECT COLUMN_NAME
       FROM INFORMATION_SCHEMA.COLUMNS
       WHERE TABLE_SCHEMA = DATABASE()
         AND TABLE_NAME = 'users'
         AND COLUMN_NAME = ?`,
      [name],
    );

    if (!found.length) {
      await pool.query(`ALTER TABLE users ADD COLUMN ${name} ${definition}`);
    }
  }
}

function isDeveloper(userId, username) {
  return (
    DEVELOPER_USER_IDS.has(String(userId)) ||
    DEVELOPER_USERNAMES.has(String(username || "").toLowerCase())
  );
}

// ============================================================
// USER PROFILES
// ============================================================

async function getUserProfile(userId, viewer = userId) {
  const [rows] = await pool.execute(
    `SELECT
       id,
       username,
       display_name AS displayName,
       bio,
       is_verified AS isVerified,
       avatar_url AS avatarUrl,
       cover_url AS coverUrl,
       created_at AS createdAt
     FROM users
     WHERE id = ?
     LIMIT 1`,
    [userId],
  );

  if (!rows.length) return null;

  return {
    ...rows[0],
    ...(await social.stats(pool, userId, viewer)),
    isVerified: Number(rows[0].isVerified) === 1,
    isDeveloper: isDeveloper(rows[0].id, rows[0].username),
  };
}

// Проверка формата изображения по его сигнатуре.
function detectImageType(buffer) {
  if (
    buffer.length >= 3 &&
    buffer[0] === 0xff &&
    buffer[1] === 0xd8 &&
    buffer[2] === 0xff
  ) {
    return { extension: "jpg", mimeType: "image/jpeg" };
  }

  if (
    buffer.length >= 8 &&
    buffer
      .subarray(0, 8)
      .equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))
  ) {
    return { extension: "png", mimeType: "image/png" };
  }

  if (
    buffer.length >= 12 &&
    buffer.subarray(0, 4).toString("ascii") === "RIFF" &&
    buffer.subarray(8, 12).toString("ascii") === "WEBP"
  ) {
    return { extension: "webp", mimeType: "image/webp" };
  }

  return null;
}

async function removePreviousUpload(url) {
  if (typeof url !== "string" || !url.startsWith("/uploads/")) {
    return;
  }

  const filename = path.basename(url.split("?")[0]);

  if (!filename) return;

  try {
    await fs.promises.unlink(path.join(UPLOAD_DIR, filename));
  } catch (error) {
    if (error.code !== "ENOENT") {
      console.warn("[Bingo] Could not remove previous profile image.");
    }
  }
}

// ============================================================
// AUTHENTICATION
// ============================================================

function makeToken(user) {
  return jwt.sign(
    {
      id: user.id,
      username: user.username,
      authVersion: Number(user.authVersion || 0),
    },
    JWT_SECRET,
    {
      expiresIn: "30d",
    },
  );
}

// Кэш данных пользователя.
const AUTH_CACHE_TTL_MS = 30 * 1000;
const AUTH_CACHE_MAX_ENTRIES = 5000;
const authCache = new Map();

async function getAuthRecord(userId) {
  const key = String(userId);
  const now = Date.now();
  const cached = authCache.get(key);

  if (cached && cached.expiresAt > now) {
    authCache.delete(key);
    authCache.set(key, cached);
    return cached;
  }

  const [rows] = await pool.execute(
    `SELECT auth_version, username, display_name
     FROM users
     WHERE id = ?
     LIMIT 1`,
    [userId],
  );

  if (!rows.length) {
    authCache.delete(key);
    return null;
  }

  if (authCache.size >= AUTH_CACHE_MAX_ENTRIES) {
    authCache.delete(authCache.keys().next().value);
  }

  const record = {
    authVersion: Number(rows[0].auth_version ?? 0),
    username: rows[0].username,
    displayName: rows[0].display_name,
    expiresAt: now + AUTH_CACHE_TTL_MS,
  };

  authCache.set(key, record);

  return record;
}

function invalidateAuthRecord(userId) {
  authCache.delete(String(userId));
}

// Сброс кэша при отключении пользователя после сброса пароля.
const authIo = {
  in(room) {
    const match = /^user:(\d+)$/.exec(String(room));

    if (match) {
      invalidateAuthRecord(match[1]);
    }

    return io.in(room);
  },
};

app.use("/api/auth", createAuthRouter(pool, JWT_SECRET, makeToken, authIo));

// Проверка JWT.
async function auth(req, res, next) {
  const header = req.headers.authorization || "";

  const token = header.startsWith("Bearer ") ? header.slice(7).trim() : "";

  if (!token) {
    return res.status(401).json({
      error: "AUTH_REQUIRED",
    });
  }

  let payload;

  try {
    payload = jwt.verify(token, JWT_SECRET);
  } catch (_error) {
    return res.status(401).json({
      error: "INVALID_OR_EXPIRED_TOKEN",
    });
  }

  if (!payload || !payload.id) {
    return res.status(401).json({
      error: "INVALID_OR_EXPIRED_TOKEN",
    });
  }

  try {
    const record = await getAuthRecord(payload.id);

    if (!record) {
      return res.status(401).json({
        error: "SESSION_REVOKED",
      });
    }

    const tokenVersion = Number(payload.authVersion ?? 0);
    const currentVersion = record.authVersion;

    if (
      !Number.isSafeInteger(tokenVersion) ||
      !Number.isSafeInteger(currentVersion) ||
      tokenVersion !== currentVersion
    ) {
      return res.status(401).json({
        error: "SESSION_REVOKED",
      });
    }

    req.user = payload;

    return next();
  } catch (error) {
    console.error(
      "[Bingo] Auth database check failed:",
      error.code || error.message,
    );

    return res.status(503).json({
      error: "AUTH_CHECK_UNAVAILABLE",
    });
  }
}

// ============================================================
// CHAT HELPERS
// ============================================================

async function isMember(conversationId, userId, db = pool) {
  const id = Number(conversationId);

  if (!Number.isSafeInteger(id) || id <= 0 || !userId) {
    return false;
  }

  const [rows] = await db.execute(
    `SELECT 1
     FROM conversation_members
     WHERE conversation_id = ?
       AND user_id = ?
     LIMIT 1`,
    [id, userId],
  );

  return rows.length > 0;
}

// ============================================================
// BASIC ROUTES
// ============================================================

app.get("/", (_req, res) => {
  res.json({
    name: "Bingo Server",
    status: "running",
  });
});

app.get("/health", (_req, res) => {
  res.json({
    status: "ok",
  });
});

app.get("/ready", async (_req, res) => {
  try {
    await pool.query("SELECT 1");

    return res.json({
      status: "ready",
      database: "connected",
    });
  } catch (error) {
    return res.status(503).json({
      status: "not_ready",
      database: "disconnected",
      code: error.code || "DB_ERROR",
    });
  }
});

app.post("/api/auth/register-legacy-disabled", (_req, res) => {
  return res.status(410).json({
    error: "USE_VERIFIED_REGISTRATION",
  });
});

// ============================================================
// CURRENT USER PROFILE
// ============================================================

app.get("/api/users/me", auth, async (req, res, next) => {
  try {
    const user = await getUserProfile(req.user.id);

    if (!user) {
      return res.status(404).json({
        error: "USER_NOT_FOUND",
      });
    }

    return res.json({ user });
  } catch (error) {
    return next(error);
  }
});

// Изменение собственного профиля.
app.put("/api/users/me", auth, async (req, res, next) => {
  try {
    const username = String(req.body?.username || "")
      .trim()
      .toLowerCase();

    const displayName = String(req.body?.displayName || "").trim();

    const bio = String(req.body?.bio || "").trim();

    if (!/^[a-z0-9_]{3,32}$/.test(username)) {
      return res.status(400).json({
        error: "INVALID_NICKNAME",
      });
    }

    if (!displayName || displayName.length > 64) {
      return res.status(400).json({
        error: "INVALID_DISPLAY_NAME",
      });
    }

    if (bio.length > 500) {
      return res.status(400).json({
        error: "BIO_TOO_LONG",
      });
    }

    const [existing] = await pool.execute(
      `SELECT id
       FROM users
       WHERE username = ?
         AND id <> ?
       LIMIT 1`,
      [username, req.user.id],
    );

    if (existing.length) {
      return res.status(409).json({
        error: "USERNAME_TAKEN",
      });
    }

    await pool.execute(
      `UPDATE users
       SET username = ?,
           display_name = ?,
           bio = ?
       WHERE id = ?`,
      [username, displayName, bio || null, req.user.id],
    );

    invalidateAuthRecord(req.user.id);

    const user = await getUserProfile(req.user.id);

    if (!user) {
      return res.status(404).json({
        error: "USER_NOT_FOUND",
      });
    }

    return res.json({ user });
  } catch (error) {
    if (error.code === "ER_DUP_ENTRY") {
      return res.status(409).json({
        error: "USERNAME_TAKEN",
      });
    }

    return next(error);
  }
});

// ============================================================
// IMAGE UPLOAD
// ============================================================

app.put(
  "/api/users/me/images/:kind",
  auth,
  express.raw({
    type: ["image/jpeg", "image/png", "image/webp"],
    limit: "4mb",
  }),
  async (req, res, next) => {
    try {
      const kind = req.params.kind;

      if (kind !== "avatar" && kind !== "cover") {
        return res.status(400).json({
          error: "INVALID_IMAGE_KIND",
        });
      }

      if (!Buffer.isBuffer(req.body) || req.body.length === 0) {
        return res.status(400).json({
          error: "INVALID_IMAGE",
        });
      }

      const imageType = detectImageType(req.body);

      const declaredType = String(req.headers["content-type"] || "")
        .split(";")[0]
        .trim()
        .toLowerCase();

      if (!imageType || imageType.mimeType !== declaredType) {
        return res.status(415).json({
          error: "UNSUPPORTED_IMAGE_TYPE",
        });
      }

      await fs.promises.mkdir(UPLOAD_DIR, {
        recursive: true,
      });

      const filename = `${req.user.id}-${kind}-${crypto.randomUUID()}.${imageType.extension}`;

      const filePath = path.join(UPLOAD_DIR, filename);

      const publicUrl = `/uploads/${filename}`;

      const column = kind === "avatar" ? "avatar_url" : "cover_url";

      await fs.promises.writeFile(filePath, req.body, { flag: "wx" });

      try {
        const [previousRows] = await pool.execute(
          `SELECT ${column} AS imageUrl
           FROM users
           WHERE id = ?
           LIMIT 1`,
          [req.user.id],
        );

        if (!previousRows.length) {
          await fs.promises.unlink(filePath).catch(() => {});

          return res.status(404).json({
            error: "USER_NOT_FOUND",
          });
        }

        await pool.execute(`UPDATE users SET ${column} = ? WHERE id = ?`, [
          publicUrl,
          req.user.id,
        ]);

        await removePreviousUpload(previousRows[0].imageUrl);
      } catch (error) {
        await fs.promises.unlink(filePath).catch(() => {});
        throw error;
      }

      const user = await getUserProfile(req.user.id);

      return res.json({
        user,
        imageUrl: publicUrl,
      });
    } catch (error) {
      return next(error);
    }
  },
);

// ============================================================
// PUBLIC USER PROFILE
// ============================================================

// Просмотр профиля другого пользователя.
// Возвращаем публичные данные, исключая пароль,
// email и телефон.
app.get("/api/users/:id", auth, async (req, res, next) => {
  try {
    const userId = Number(req.params.id);

    if (!Number.isSafeInteger(userId) || userId <= 0) {
      return res.status(400).json({
        error: "INVALID_USER_ID",
      });
    }

    const user = await getUserProfile(userId, req.user.id);

    if (!user) {
      return res.status(404).json({
        error: "USER_NOT_FOUND",
      });
    }

    return res.json({ user });
  } catch (error) {
    return next(error);
  }
});

// ============================================================
// USER SEARCH
// ============================================================

app.get("/api/users", auth, async (req, res, next) => {
  try {
    const q = String(req.query.q || "")
      .trim()
      .slice(0, 64);

    if (!q) {
      return res.json({
        users: [],
      });
    }

    const escaped = q.replace(/[!%_]/g, (c) => "!" + c);
    const select =
      "SELECT id, username, display_name AS displayName, avatar_url AS avatarUrl FROM users WHERE id<>? AND ";
    const [rows] = await pool.execute(
      select + "username LIKE ? ESCAPE '!' ORDER BY username LIMIT 50",
      [req.user.id, escaped + "%"],
    );
    if (rows.length < 50) {
      const [more] = await pool.execute(
        select +
          "username NOT LIKE ? ESCAPE '!' AND (username LIKE ? ESCAPE '!' OR display_name LIKE ? ESCAPE '!') ORDER BY username LIMIT 50",
        [req.user.id, escaped + "%", "%" + escaped + "%", "%" + escaped + "%"],
      );
      rows.push(...more.slice(0, 50 - rows.length));
    }
    return res.json({
      users: rows,
    });
  } catch (error) {
    return next(error);
  }
});

// ============================================================
// CREATE CONVERSATION
// ============================================================

app.post("/api/conversations", auth, async (req, res, next) => {
  const otherUserId = Number(req.body?.userId);
  const currentUserId = Number(req.user.id);

  if (
    !Number.isSafeInteger(otherUserId) ||
    otherUserId <= 0 ||
    otherUserId === currentUserId
  ) {
    return res.status(400).json({
      error: "INVALID_USER_ID",
    });
  }

  let conn;

  try {
    conn = await pool.getConnection();

    await conn.beginTransaction();

    const [users] = await conn.execute(
      "SELECT id FROM users WHERE id IN (?, ?)",
      [currentUserId, otherUserId],
    );

    if (users.length !== 2) {
      await conn.rollback();

      return res.status(404).json({
        error: "USER_NOT_FOUND",
      });
    }

    const keys = [
      Math.min(currentUserId, otherUserId),
      Math.max(currentUserId, otherUserId),
    ];
    const lookup = "SELECT chat AS id FROM direct_pairs WHERE lo=? AND hi=?";
    const [[existing]] = await conn.execute(lookup, keys);
    if (existing) {
      await conn.commit();
      return res.json({ conversationId: existing.id, existing: true });
    }
    const [created] = await conn.execute(
      "INSERT INTO conversations () VALUES ()",
    );
    try {
      await conn.execute("INSERT INTO direct_pairs VALUES (?,?,?)", [
        ...keys,
        created.insertId,
      ]);
    } catch (e) {
      if (e.code !== "ER_DUP_ENTRY") throw e;
      await conn.rollback();
      const [[winner]] = await conn.execute(lookup, keys);
      if (!winner) throw e;
      return res.json({ conversationId: winner.id, existing: true });
    }
    await conn.execute(
      `INSERT INTO conversation_members
         (conversation_id, user_id)
       VALUES
         (?, ?),
         (?, ?)`,
      [created.insertId, currentUserId, created.insertId, otherUserId],
    );

    await conn.commit();

    io.to("user:" + otherUserId).emit("conversation:new", {
      conversationId: created.insertId,
    });
    return res.status(201).json({
      conversationId: created.insertId,
      existing: false,
    });
  } catch (error) {
    if (conn) {
      try {
        await conn.rollback();
      } catch (_rollbackError) {
        // Транзакция могла уже завершиться.
      }
    }

    return next(error);
  } finally {
    if (conn) {
      conn.release();
    }
  }
});

// ============================================================
// CONVERSATIONS LIST
// ============================================================

// Список диалогов с фотографиями собеседников.
app.get("/api/conversations", auth, async (req, res, next) => {
  try {
    const [rows] = await pool.execute(
      `SELECT
         c.id AS conversationId,
         c.created_at AS createdAt,

         last_message.id AS lastId, last_message.body AS lastMessage,
         last_message.created_at AS lastMessageAt,

         peer_member.user_id AS peerUserId,
         peer_user.username AS peerUsername,
         peer_user.display_name AS peerDisplayName,
         peer_user.avatar_url AS peerAvatarUrl

       FROM conversation_members cm

       JOIN conversations c
         ON c.id = cm.conversation_id

       LEFT JOIN messages last_message
         ON last_message.id = (
           SELECT m.id
           FROM messages m
           WHERE m.conversation_id = c.id ORDER BY m.id DESC LIMIT 1
         )

       LEFT JOIN conversation_members peer_member
         ON peer_member.conversation_id = c.id
        AND peer_member.user_id <> cm.user_id

       LEFT JOIN users peer_user
         ON peer_user.id = peer_member.user_id

       WHERE cm.user_id = ?
         AND NOT EXISTS (SELECT 1 FROM chat_aliases a WHERE a.old_id=c.id)
       ORDER BY
         COALESCE(last_message.created_at, c.created_at) DESC, last_message.id DESC, c.id DESC`,
      [req.user.id],
    );

    return res.json({
      conversations: rows,
    });
  } catch (error) {
    return next(error);
  }
});

// ============================================================
// MESSAGE HISTORY
// ============================================================

social.mount(app, pool, auth);

async function canonical(id) {
  if (!Number.isSafeInteger(id) || id < 1) return id;
  const [[alias]] = await pool.execute(
    "SELECT chat FROM chat_aliases WHERE old_id=?",
    [id],
  );
  return alias?.chat || id;
}

app.get("/api/conversations/:id/messages", auth, async (req, res, next) => {
  try {
    const id = await canonical(Number(req.params.id));
    const forward = req.query.after != null;
    const cursor = Number(
      forward ? req.query.after : (req.query.before ?? Number.MAX_SAFE_INTEGER),
    );
    if (!Number.isSafeInteger(id) || id <= 0)
      return res.status(400).json({ error: "INVALID_CONVERSATION_ID" });
    if (
      !Number.isSafeInteger(cursor) ||
      cursor < (forward ? 0 : 1) ||
      (forward && req.query.before != null)
    )
      return res.status(400).json({ error: "INVALID_MESSAGE_CURSOR" });
    if (!(await isMember(id, req.user.id)))
      return res.status(403).json({ error: "NOT_A_MEMBER" });
    const [messages] = await pool.execute(
      `SELECT m.id, m.conversation_id AS conversationId,
      m.sender_id AS senderId,u.username AS senderUsername,u.display_name AS senderDisplayName,
      m.body,m.created_at AS createdAt,m.reply_to AS replyTo,r.body AS quote
      FROM messages m JOIN users u ON u.id=m.sender_id
      LEFT JOIN messages r ON r.id=m.reply_to AND r.conversation_id=m.conversation_id
      WHERE m.conversation_id=? AND m.id ${forward ? ">" : "<"} ?
      ORDER BY m.id ${forward ? "ASC" : "DESC"} LIMIT 50`,
      [id, cursor],
    );
    const [[peer]] = await pool.execute(
      "SELECT MAX(last_id) AS seen FROM chat_reads WHERE chat=? AND reader<>?",
      [id, req.user.id],
    );
    res.json({
      messages: forward ? messages : messages.reverse(),
      seen: peer.seen || 0,
    });
  } catch (e) {
    next(e);
  }
});

async function recipients(id) {
  const [members] = await pool.execute(
    "SELECT user_id FROM conversation_members WHERE conversation_id=?",
    [id],
  );
  return members.map((row) => "user:" + row.user_id);
}

app.put("/api/conversations/:id/read", auth, async (req, res, next) => {
  try {
    const id = await canonical(Number(req.params.id)),
      last = Number(req.body?.lastId);
    if (
      !Number.isSafeInteger(last) ||
      last <= 0 ||
      !(await isMember(id, req.user.id))
    )
      return res.status(400).json({ error: "INVALID_MESSAGE_CURSOR" });
    const [result] = await pool.execute(
      `INSERT INTO chat_reads(chat,reader,last_id)
      SELECT ?,?,id FROM messages WHERE conversation_id=? AND id=?
      ON DUPLICATE KEY UPDATE last_id=GREATEST(last_id,VALUES(last_id))`,
      [id, req.user.id, id, last],
    );
    if (result.affectedRows)
      io.to(await recipients(id)).emit("message:read", {
        conversationId: id,
        userId: req.user.id,
        lastId: last,
      });
    res.json({ ok: true });
  } catch (e) {
    next(e);
  }
});

// SAVE MESSAGE
// ============================================================

async function saveMessage(userId, conversationId, body, options = {}) {
  const normalizedConversationId = await canonical(Number(conversationId));

  if (
    !Number.isSafeInteger(normalizedConversationId) ||
    normalizedConversationId <= 0
  ) {
    throw Object.assign(new Error("INVALID_CONVERSATION_ID"), { status: 400 });
  }

  if (typeof body !== "string") {
    throw Object.assign(new Error("MESSAGE_LENGTH"), { status: 400 });
  }

  const message = body.trim();

  if (!message || message.length > 5000) {
    throw Object.assign(new Error("MESSAGE_LENGTH"), { status: 400 });
  }

  const sender = await getAuthRecord(userId);

  if (!sender) {
    throw Object.assign(new Error("NOT_A_MEMBER"), { status: 403 });
  }

  const key = options.clientKey ?? null,
    reply = options.replyTo ?? null;
  if (
    (key != null &&
      (typeof key !== "string" || !/^[-a-zA-Z0-9_]{1,64}$/.test(key))) ||
    (reply != null && !Number.isSafeInteger(reply))
  )
    throw Object.assign(new Error("INVALID_MESSAGE_CURSOR"), { status: 400 });
  const rooms = await recipients(normalizedConversationId);
  if (!rooms.includes("user:" + userId))
    throw Object.assign(new Error("NOT_A_MEMBER"), { status: 403 });
  if (reply != null) {
    const [[target]] = await pool.execute(
      "SELECT id FROM messages WHERE id=? AND conversation_id=?",
      [reply, normalizedConversationId],
    );
    if (!target)
      throw Object.assign(new Error("INVALID_MESSAGE_CURSOR"), { status: 400 });
  }
  const [result] = await pool.execute(
    `INSERT INTO messages (conversation_id,sender_id,body,client_key,reply_to)
    VALUES (?,?,?,?,?) ON DUPLICATE KEY UPDATE id=LAST_INSERT_ID(id)`,
    [normalizedConversationId, userId, message, key, reply],
  );
  const [[row]] = await pool.execute(
    `SELECT m.id,m.body,m.created_at AS createdAt,m.reply_to AS replyTo,r.body AS quote
    FROM messages m LEFT JOIN messages r ON r.id=m.reply_to AND r.conversation_id=m.conversation_id
    WHERE m.id=? AND m.conversation_id=? AND m.sender_id=?`,
    [result.insertId, normalizedConversationId, userId],
  );
  if (!row || row.body !== message || row.replyTo !== reply)
    throw Object.assign(new Error("MESSAGE_CONFLICT"), { status: 409 });
  const saved = {
    ...row,
    conversationId: normalizedConversationId,
    senderId: Number(userId),
    senderUsername: sender.username,
    senderDisplayName: sender.displayName,
  };
  io.to(rooms).emit("message:new", saved);
  return saved;
}

// ============================================================
// SEND MESSAGE
// ============================================================

app.post("/api/conversations/:id/messages", auth, async (req, res, next) => {
  try {
    const saved = await saveMessage(
      req.user.id,
      Number(req.params.id),
      req.body?.body,
      req.body,
    );

    return res.status(201).json({
      message: saved,
    });
  } catch (error) {
    return next(error);
  }
});

// ============================================================
// SOCKET.IO AUTHENTICATION
// ============================================================

io.use(async (socket, next) => {
  const token = socket.handshake.auth?.token;

  if (!token) {
    return next(new Error("AUTH_REQUIRED"));
  }

  let payload;

  try {
    payload = jwt.verify(token, JWT_SECRET);
  } catch (_error) {
    return next(new Error("INVALID_TOKEN"));
  }

  if (!payload?.id) {
    return next(new Error("INVALID_TOKEN"));
  }

  try {
    const record = await getAuthRecord(payload.id);

    if (!record) {
      return next(new Error("SESSION_REVOKED"));
    }

    const tokenVersion = Number(payload.authVersion ?? 0);
    const currentVersion = record.authVersion;

    if (
      !Number.isSafeInteger(tokenVersion) ||
      !Number.isSafeInteger(currentVersion) ||
      tokenVersion !== currentVersion
    ) {
      return next(new Error("SESSION_REVOKED"));
    }

    socket.user = payload;

    return next();
  } catch (error) {
    console.error(
      "[Bingo] Socket auth database check failed:",
      error.code || error.message,
    );

    return next(new Error("AUTH_CHECK_UNAVAILABLE"));
  }
});

// ============================================================
// SOCKET.IO CONNECTION
// ============================================================

io.on("connection", (socket) => {
  socket.join(`user:${socket.user.id}`);

  // Вступление в комнату диалога.
  socket.on("conversation:join", async (data, callback) => {
    try {
      const conversationId = Number(data?.conversationId);

      if (!Number.isSafeInteger(conversationId) || conversationId <= 0) {
        throw new Error("INVALID_CONVERSATION_ID");
      }

      if (!(await isMember(conversationId, socket.user.id))) {
        throw new Error("NOT_A_MEMBER");
      }

      socket.join(`conversation:${conversationId}`);

      if (typeof callback === "function") {
        callback({
          ok: true,
          conversationId,
        });
      }
    } catch (error) {
      if (typeof callback === "function") {
        callback({
          ok: false,
          error: error.message,
        });
      }
    }
  });

  // Отправка сообщения через Socket.IO.
  socket.on("message:send", async (data, callback) => {
    try {
      const message = await saveMessage(
        socket.user.id,
        Number(data?.conversationId),
        data?.body,
        data,
      );

      if (typeof callback === "function") {
        callback({
          ok: true,
          message,
        });
      }
    } catch (error) {
      if (typeof callback === "function") {
        callback({
          ok: false,
          error: error.message,
        });
      }
    }
  });
});

// ============================================================
// ERROR HANDLER
// ============================================================

app.use((error, _req, res, _next) => {
  if (res.headersSent) return;

  const status = Number(error.status) || 500;

  console.error("[Bingo] Request failed:", {
    status,
    code: error.code || error.message || "UNKNOWN_ERROR",
  });

  return res.status(status).json({
    error: status >= 500 ? "INTERNAL_SERVER_ERROR" : error.message,
  });
});

// ============================================================
// START SERVER
// ============================================================

async function start() {
  await initializeDatabase();
  await ensureAuthSchema(pool);
  await ensureUserProfileSchema();
  await social.install(pool);

  await fs.promises.mkdir(UPLOAD_DIR, {
    recursive: true,
  });

  server.listen(PORT, HOST, () => {
    console.log(`[Bingo] Server started on ${HOST}:${PORT}`);
    console.log("[Bingo] Database connected; tables checked/created.");
  });
}

start().catch((error) => {
  console.error("[Bingo] Startup failed:", {
    code: error.code || "UNKNOWN",
    message: error.message || "No error message",
    sqlState: error.sqlState || null,
  });

  process.exit(1);
});

// ============================================================
// SHUTDOWN
// ============================================================

async function shutdown(signal) {
  console.log(`[Bingo] ${signal}: shutting down`);

  io.close(async () => {
    try {
      await pool.end();
    } catch (error) {
      console.error("[Bingo] Shutdown error:", error.message);
    }

    process.exit(0);
  });

  setTimeout(() => process.exit(1), 10000).unref();
}

process.on("SIGINT", () => shutdown("SIGINT"));
process.on("SIGTERM", () => shutdown("SIGTERM"));
