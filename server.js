require("dotenv").config();

const http = require("http");
const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const mysql = require("mysql2/promise");
const { Server } = require("socket.io");
const { createAuthRouter, ensureAuthSchema } = require("./auth");

const app = express();
const server = http.createServer(app);
const PORT = Number(process.env.SERVER_PORT || process.env.PORT || 4053);
const HOST = "0.0.0.0";
const JWT_SECRET = process.env.JWT_SECRET;
const corsOrigins = (process.env.CORS_ORIGINS || "*").split(",").map(s => s.trim()).filter(Boolean);
const corsConfig = corsOrigins.includes("*") ? { origin: "*" } : { origin: corsOrigins };

if (!JWT_SECRET || JWT_SECRET.length < 32) {
  console.error("[Bingo] JWT_SECRET отсутствует или слишком короткий. Проверь .env");
  process.exit(1);
}
if (!process.env.DB_HOST || !process.env.DB_NAME || !process.env.DB_USER ||
    !process.env.DB_PASSWORD || process.env.DB_USER.startsWith("ВПИШИ_") ||
    process.env.DB_PASSWORD.startsWith("ВПИШИ_")) {
  console.error("[Bingo] Заполни DB_USER и DB_PASSWORD в .env данными MariaDB из панели хостинга.");
  process.exit(1);
}

const pool = mysql.createPool({
  host: process.env.DB_HOST,
  port: Number(process.env.DB_PORT || 3306),
  database: process.env.DB_NAME,
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  waitForConnections: true,
  connectionLimit: Number(process.env.DB_CONNECTION_LIMIT || 5),
  queueLimit: 0,
  connectTimeout: 10000,
  charset: "utf8mb4"
});

const io = new Server(server, { cors: corsConfig });
app.use(helmet({ crossOriginResourcePolicy: { policy: "cross-origin" } }));
app.use(cors(corsConfig));
app.use(express.json({ limit: "1mb" }));

async function initializeDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
      username VARCHAR(32) NOT NULL UNIQUE,
      display_name VARCHAR(64) NOT NULL,
      password_hash VARCHAR(255) NOT NULL,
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
      CONSTRAINT fk_cm_conversation FOREIGN KEY (conversation_id) REFERENCES conversations(id) ON DELETE CASCADE,
      CONSTRAINT fk_cm_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
  `);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS messages (
      id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
      conversation_id BIGINT UNSIGNED NOT NULL,
      sender_id BIGINT UNSIGNED NOT NULL,
      body TEXT NOT NULL,
      created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
      INDEX idx_messages_conversation_id_id (conversation_id, id),
      CONSTRAINT fk_msg_conversation FOREIGN KEY (conversation_id) REFERENCES conversations(id) ON DELETE CASCADE,
      CONSTRAINT fk_msg_sender FOREIGN KEY (sender_id) REFERENCES users(id) ON DELETE CASCADE
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
  `);
}

function makeToken(user) {
  return jwt.sign({ id: user.id, username: user.username }, JWT_SECRET, { expiresIn: "30d" });
}
app.use("/api/auth", createAuthRouter(pool, JWT_SECRET, makeToken));

function auth(req, res, next) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : "";
  if (!token) return res.status(401).json({ error: "AUTH_REQUIRED" });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({ error: "INVALID_OR_EXPIRED_TOKEN" });
  }
}
async function isMember(conversationId, userId) {
  const [rows] = await pool.execute(
    "SELECT 1 FROM conversation_members WHERE conversation_id = ? AND user_id = ?",
    [conversationId, userId]
  );
  return rows.length > 0;
}

app.get("/", (_req, res) => res.json({ name: "Bingo Server", status: "running" }));
app.get("/health", (_req, res) => res.json({ status: "ok" }));
app.get("/ready", async (_req, res) => {
  try { await pool.query("SELECT 1"); res.json({ status: "ready", database: "connected" }); }
  catch (e) { res.status(503).json({ status: "not_ready", database: "disconnected", code: e.code || "DB_ERROR" }); }
});

app.post("/api/auth/register-legacy-disabled", async (req, res) => res.status(410).json({ error: "USE_VERIFIED_REGISTRATION" }));
/* LEGACY REGISTRATION DISABLED
app.post("/api/auth/register", async (req, res, next) => {
  try {
    const username = String(req.body.username || "").trim().toLowerCase();
    const displayName = String(req.body.displayName || username).trim();
    const password = String(req.body.password || "");
    if (!/^[a-z0-9_]{3,32}$/.test(username))
      return res.status(400).json({ error: "USERNAME_RULE", message: "Логин: 3–32 символа, латиница, цифры и _." });
    if (password.length < 6)
      return res.status(400).json({ error: "PASSWORD_TOO_SHORT", message: "Пароль должен быть не короче 6 символов." });
    if (!displayName || displayName.length > 64)
      return res.status(400).json({ error: "INVALID_DISPLAY_NAME" });
    const hash = await bcrypt.hash(password, 10);
    const [result] = await pool.execute(
      "INSERT INTO users (username, display_name, password_hash) VALUES (?, ?, ?)",
      [username, displayName, hash]
    );
    const user = { id: result.insertId, username, displayName };
    res.status(201).json({ token: makeToken(user), user });
  } catch (e) {
    if (e.code === "ER_DUP_ENTRY") return res.status(409).json({ error: "USERNAME_TAKEN" });
    next(e);
  }
});

*/
/* LEGACY LOGIN DISABLED
app.post("/api/auth/login", async (req, res, next) => {
  try {
    const username = String(req.body.username || "").trim().toLowerCase();
    const password = String(req.body.password || "");
    const [rows] = await pool.execute(
      "SELECT id, username, display_name, password_hash FROM users WHERE username = ?",
      [username]
    );
    if (!rows.length || !(await bcrypt.compare(password, rows[0].password_hash)))
      return res.status(401).json({ error: "INVALID_CREDENTIALS" });
    const row = rows[0];
    const user = { id: row.id, username: row.username, displayName: row.display_name };
    res.json({ token: makeToken(user), user });
  } catch (e) { next(e); }
});

*/
app.get("/api/users/me", auth, async (req, res, next) => {
  try {
    const [rows] = await pool.execute(
      "SELECT id, username, display_name AS displayName, created_at AS createdAt FROM users WHERE id = ?",
      [req.user.id]
    );
    if (!rows.length) return res.status(404).json({ error: "USER_NOT_FOUND" });
    res.json({ user: rows[0] });
  } catch (e) { next(e); }
});

app.get("/api/users", auth, async (req, res, next) => {
  try {
    const q = String(req.query.q || "").trim();
    const [rows] = await pool.execute(
      `SELECT id, username, display_name AS displayName
       FROM users WHERE id <> ? AND (username LIKE ? OR display_name LIKE ?)
       ORDER BY username LIMIT 50`,
      [req.user.id, `%${q}%`, `%${q}%`]
    );
    res.json({ users: rows });
  } catch (e) { next(e); }
});

app.post("/api/conversations", auth, async (req, res, next) => {
  const otherUserId = Number(req.body.userId);
  if (!Number.isSafeInteger(otherUserId) || otherUserId <= 0 || otherUserId === Number(req.user.id))
    return res.status(400).json({ error: "INVALID_USER_ID" });
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    const [users] = await conn.execute("SELECT id FROM users WHERE id IN (?, ?)", [req.user.id, otherUserId]);
    if (users.length !== 2) { await conn.rollback(); return res.status(404).json({ error: "USER_NOT_FOUND" }); }
    const [existing] = await conn.execute(
      `SELECT c.id FROM conversations c
       JOIN conversation_members a ON a.conversation_id = c.id AND a.user_id = ?
       JOIN conversation_members b ON b.conversation_id = c.id AND b.user_id = ?
       WHERE (SELECT COUNT(*) FROM conversation_members x WHERE x.conversation_id = c.id) = 2
       LIMIT 1`,
      [req.user.id, otherUserId]
    );
    if (existing.length) {
      await conn.commit();
      return res.json({ conversationId: existing[0].id, existing: true });
    }
    const [created] = await conn.execute("INSERT INTO conversations () VALUES ()");
    await conn.execute(
      "INSERT INTO conversation_members (conversation_id, user_id) VALUES (?, ?), (?, ?)",
      [created.insertId, req.user.id, created.insertId, otherUserId]
    );
    await conn.commit();
    res.status(201).json({ conversationId: created.insertId, existing: false });
  } catch (e) { await conn.rollback(); next(e); }
  finally { conn.release(); }
});

app.get("/api/conversations", auth, async (req, res, next) => {
  try {
    const [rows] = await pool.execute(
      `SELECT c.id AS conversationId, c.created_at AS createdAt,
        (SELECT m.body FROM messages m WHERE m.conversation_id = c.id ORDER BY m.id DESC LIMIT 1) AS lastMessage,
        (SELECT m.created_at FROM messages m WHERE m.conversation_id = c.id ORDER BY m.id DESC LIMIT 1) AS lastMessageAt
       FROM conversations c JOIN conversation_members cm ON cm.conversation_id = c.id
       WHERE cm.user_id = ? ORDER BY COALESCE(lastMessageAt, c.created_at) DESC`,
      [req.user.id]
    );
    res.json({ conversations: rows });
  } catch (e) { next(e); }
});

app.get("/api/conversations/:id/messages", auth, async (req, res, next) => {
  try {
    const conversationId = Number(req.params.id);
    if (!await isMember(conversationId, req.user.id)) return res.status(403).json({ error: "NOT_A_MEMBER" });
    const before = Number(req.query.before || Number.MAX_SAFE_INTEGER);
    const [rows] = await pool.execute(
      `SELECT m.id, m.conversation_id AS conversationId, m.sender_id AS senderId,
        u.username AS senderUsername, u.display_name AS senderDisplayName,
        m.body, m.created_at AS createdAt
       FROM messages m JOIN users u ON u.id = m.sender_id
       WHERE m.conversation_id = ? AND m.id < ?
       ORDER BY m.id DESC LIMIT 50`,
      [conversationId, before]
    );
    res.json({ messages: rows.reverse() });
  } catch (e) { next(e); }
});

async function saveMessage(userId, conversationId, body) {
  if (!Number.isSafeInteger(conversationId) || conversationId <= 0) throw Object.assign(new Error("INVALID_CONVERSATION_ID"), { status: 400 });
  const message = String(body || "").trim();
  if (!message || message.length > 5000) throw Object.assign(new Error("MESSAGE_LENGTH"), { status: 400 });
  if (!await isMember(conversationId, userId)) throw Object.assign(new Error("NOT_A_MEMBER"), { status: 403 });
  const [result] = await pool.execute(
    "INSERT INTO messages (conversation_id, sender_id, body) VALUES (?, ?, ?)",
    [conversationId, userId, message]
  );
  const [rows] = await pool.execute(
    `SELECT m.id, m.conversation_id AS conversationId, m.sender_id AS senderId,
      u.username AS senderUsername, u.display_name AS senderDisplayName,
      m.body, m.created_at AS createdAt
     FROM messages m JOIN users u ON u.id = m.sender_id WHERE m.id = ?`,
    [result.insertId]
  );
  const saved = rows[0];
  io.to(`conversation:${conversationId}`).emit("message:new", saved);
  return saved;
}

app.post("/api/conversations/:id/messages", auth, async (req, res, next) => {
  try {
    const saved = await saveMessage(Number(req.user.id), Number(req.params.id), req.body.body);
    res.status(201).json({ message: saved });
  } catch (e) { next(e); }
});

io.use((socket, next) => {
  try {
    const token = socket.handshake.auth && socket.handshake.auth.token;
    if (!token) return next(new Error("AUTH_REQUIRED"));
    socket.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch { next(new Error("INVALID_TOKEN")); }
});

io.on("connection", socket => {
  socket.on("conversation:join", async (data, callback) => {
    try {
      const id = Number(data && data.conversationId);
      if (!await isMember(id, socket.user.id)) throw new Error("NOT_A_MEMBER");
      socket.join(`conversation:${id}`);
      if (typeof callback === "function") callback({ ok: true, conversationId: id });
    } catch (e) {
      if (typeof callback === "function") callback({ ok: false, error: e.message });
    }
  });
  socket.on("message:send", async (data, callback) => {
    try {
      const message = await saveMessage(Number(socket.user.id), Number(data && data.conversationId), data && data.body);
      if (typeof callback === "function") callback({ ok: true, message });
    } catch (e) {
      if (typeof callback === "function") callback({ ok: false, error: e.message });
    }
  });
});

app.use((err, _req, res, _next) => {
  console.error("[NEXO]", err.code || err.message || err);
  const status = err.status || 500;
  res.status(status).json({ error: status === 500 ? "INTERNAL_SERVER_ERROR" : err.message });
});

async function start() {
  await initializeDatabase();
  await ensureAuthSchema(pool);
  server.listen(PORT, HOST, () => {
    console.log(`[Bingo] Server started on ${HOST}:${PORT}`);
    console.log("[Bingo] Database connected; tables checked/created.");
  });
}
start().catch(error => {
  console.error("[Bingo] Startup failed:", { code: error.code || "UNKNOWN", message: error.message || "No error message", sqlState: error.sqlState || null });
  process.exit(1);
});

async function shutdown(signal) {
  console.log(`[Bingo] ${signal}: shutting down`);
  server.close(async () => {
    try { io.close(); await pool.end(); } catch (e) { console.error(e.message); }
    process.exit(0);
  });
  setTimeout(() => process.exit(1), 10000).unref();
}
process.on("SIGINT", () => shutdown("SIGINT"));
process.on("SIGTERM", () => shutdown("SIGTERM"));
