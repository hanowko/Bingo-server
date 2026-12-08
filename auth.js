const express = require("express");
const bcrypt = require("bcryptjs");
const crypto = require("crypto");
const jwt = require("jsonwebtoken");
const nodemailer = require("nodemailer");

const router = express.Router();

const CODE_TTL_MINUTES = 10;
const MAX_SENDS_PER_WINDOW = 20;
const MAX_CODE_ATTEMPTS = 5;

function normalizeContact(raw) {
  const value = String(raw || "").trim();

  if (value.includes("@")) {
    const email = value.toLowerCase();

    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email) || email.length > 254) {
      return null;
    }

    return { type: "email", value: email };
  }

  const phone = value.replace(/[()\s-]/g, "");

  if (!/^\+[1-9]\d{7,14}$/.test(phone)) {
    return null;
  }

  return { type: "phone", value: phone };
}

function codeDigest(code) {
  const secret = process.env.OTP_SECRET || process.env.JWT_SECRET;

  return crypto
    .createHmac("sha256", secret)
    .update(code)
    .digest("hex");
}

function safeEqualHex(a, b) {
  const left = Buffer.from(String(a), "hex");
  const right = Buffer.from(String(b), "hex");

  return left.length === right.length &&
    crypto.timingSafeEqual(left, right);
}

function getMailTransporter() {
  const host = process.env.SMTP_HOST;
  const port = Number(process.env.SMTP_PORT || 587);
  const user = process.env.SMTP_USER;
  const pass = process.env.SMTP_PASS;

  if (!host || !user || !pass || !process.env.EMAIL_FROM) {
    throw Object.assign(
      new Error("EMAIL_DELIVERY_NOT_CONFIGURED"),
      { status: 503 }
    );
  }

  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw Object.assign(
      new Error("INVALID_SMTP_PORT"),
      { status: 500 }
    );
  }

  return nodemailer.createTransport({
    host,
    port,
    secure: port === 465,
    auth: {
      user,
      pass: pass.replace(/\s/g, "")
    },
    connectionTimeout: 15000,
    greetingTimeout: 15000,
    socketTimeout: 20000
  });
}

async function sendEmailCode(contact, code, purpose) {
  const transporter = getMailTransporter();

  const subject =
    purpose === "register"
      ? "Подтверждение регистрации Bingo"
      : "Восстановление пароля Bingo";

  const text = [
    "Здравствуйте!",
    "",
    purpose === "register"
      ? "Вы запросили регистрацию в Bingo."
      : "Вы запросили восстановление пароля Bingo.",
    "",
    "Ваш код подтверждения:",
    "",
    code,
    "",
    "Код действует 10 минут.",
    "",
    "Если вы не запрашивали этот код, просто проигнорируйте письмо.",
    "",
    "Команда Bingo"
  ].join("\n");

  try {
    await transporter.sendMail({
      from: process.env.EMAIL_FROM,
      to: contact.value,
      subject,
      text,
      html: `
        <div style="font-family:Arial,sans-serif;max-width:480px;margin:auto;padding:24px;color:#222">
          <h2>Bingo</h2>
          <p>
            ${purpose === "register"
              ? "Подтверждение регистрации"
              : "Восстановление пароля"}
          </p>
          <div style="font-size:32px;font-weight:bold;letter-spacing:8px;padding:20px;background:#f3f3f3;text-align:center;border-radius:12px">
            ${code}
          </div>
          <p>Код действует 10 минут.</p>
          <p style="color:#777;font-size:13px">
            Если вы не запрашивали этот код, проигнорируйте письмо.
          </p>
          <p>Команда Bingo</p>
        </div>
      `
    });

    console.log("[NEXO] Verification email sent:", contact.value);
  } catch (error) {
    console.error("[NEXO] SMTP diagnostic:", {
  code: error.code,
  responseCode: error.responseCode,
  command: error.command,
  response: error.response
});

    throw Object.assign(
      new Error("EMAIL_DELIVERY_FAILED"),
      { status: 502 }
    );
  } finally {
    transporter.close();
  }
}

async function deliverCode(contact, code, purpose) {
  if (contact.type === "email") {
    await sendEmailCode(contact, code, purpose);
    return;
  }

  const sid = process.env.TWILIO_ACCOUNT_SID;
  const token = process.env.TWILIO_AUTH_TOKEN;
  const from = process.env.TWILIO_FROM_NUMBER;

  if (!sid || !token || !from) {
    throw Object.assign(
      new Error("SMS_DELIVERY_NOT_CONFIGURED"),
      { status: 503 }
    );
  }

  const form = new URLSearchParams({
    To: contact.value,
    From: from,
    Body: "Bingo: ваш код " + code + ". Действует 10 минут."
  });

  const response = await fetch(
    "https://api.twilio.com/2010-04-01/Accounts/" +
      sid +
      "/Messages.json",
    {
      method: "POST",
      headers: {
        Authorization:
          "Basic " +
          Buffer.from(sid + ":" + token).toString("base64"),
        "Content-Type": "application/x-www-form-urlencoded"
      },
      body: form
    }
  );

  if (!response.ok) {
    throw Object.assign(
      new Error("SMS_DELIVERY_FAILED"),
      { status: 502 }
    );
  }
}

async function sendVerification(pool, contact, purpose, username = null) {
  const [recent] = await pool.execute(
    `SELECT COUNT(*) AS total
     FROM auth_verifications
     WHERE contact = ?
       AND purpose = ?
       AND created_at > DATE_SUB(NOW(), INTERVAL 15 MINUTE)`,
    [contact.value, purpose]
  );

  if (Number(recent[0].total) >= MAX_SENDS_PER_WINDOW) {
    throw Object.assign(
      new Error("CODE_RATE_LIMIT"),
      { status: 429 }
    );
  }

  const code = String(
    crypto.randomInt(0, 1000000)
  ).padStart(6, "0");

  await pool.execute(
    `UPDATE auth_verifications
     SET consumed_at = NOW()
     WHERE contact = ?
       AND purpose = ?
       AND consumed_at IS NULL`,
    [contact.value, purpose]
  );

  const [inserted] = await pool.execute(
    `INSERT INTO auth_verifications
     (contact, contact_type, username, purpose, code_hash, expires_at)
     VALUES (?, ?, ?, ?, ?, DATE_ADD(NOW(), INTERVAL ? MINUTE))`,
    [
      contact.value,
      contact.type,
      username,
      purpose,
      codeDigest(code),
      CODE_TTL_MINUTES
    ]
  );

  try {
    await deliverCode(contact, code, purpose);
  } catch (error) {
    await pool.execute(
      "UPDATE auth_verifications SET consumed_at = NOW() WHERE id = ?",
      [inserted.insertId]
    );

    throw error;
  }
}

function createAuthRouter(pool, jwtSecret, makeToken) {

  router.post("/register/start", async (req, res, next) => {
    try {
      const username = String(
        req.body.nickname || ""
      ).trim().toLowerCase();

      const contact = normalizeContact(req.body.contact);

      if (!/^[a-z0-9_]{3,32}$/.test(username)) {
        return res.status(400).json({
          error: "INVALID_NICKNAME"
        });
      }

      if (!contact) {
        return res.status(400).json({
          error: "INVALID_CONTACT"
        });
      }

      const field = contact.type;

      const [existing] = await pool.execute(
        "SELECT id FROM users WHERE username = ? OR " +
          field +
          " = ? LIMIT 1",
        [username, contact.value]
      );

      if (existing.length) {
        return res.status(409).json({
          error: "ACCOUNT_ALREADY_EXISTS"
        });
      }

      await sendVerification(
        pool,
        contact,
        "register",
        username
      );

      res.json({
        ok: true,
        expiresInSeconds: CODE_TTL_MINUTES * 60
      });

    } catch (error) {
      next(error);
    }
  });

  router.post("/register/verify", async (req, res, next) => {
    try {
      const username = String(
        req.body.nickname || ""
      ).trim().toLowerCase();

      const contact = normalizeContact(req.body.contact);
      const code = String(req.body.code || "").trim();

      if (
        !contact ||
        !/^[a-z0-9_]{3,32}$/.test(username) ||
        !/^\d{6}$/.test(code)
      ) {
        return res.status(400).json({
          error: "INVALID_VERIFICATION_DATA"
        });
      }

      const [rows] = await pool.execute(
        `SELECT id, code_hash, attempts, expires_at, verified_at
         FROM auth_verifications
         WHERE contact = ?
           AND username = ?
           AND purpose = 'register'
           AND consumed_at IS NULL
         ORDER BY id DESC
         LIMIT 1`,
        [contact.value, username]
      );

      if (!rows.length) {
        return res.status(400).json({
          error: "CODE_NOT_FOUND_OR_EXPIRED"
        });
      }

      const row = rows[0];

      if (Number(row.attempts) >= MAX_CODE_ATTEMPTS) {
        return res.status(429).json({
          error: "TOO_MANY_CODE_ATTEMPTS"
        });
      }

      if (new Date(row.expires_at).getTime() <= Date.now()) {
        return res.status(400).json({
          error: "CODE_EXPIRED"
        });
      }

      if (!safeEqualHex(row.code_hash, codeDigest(code))) {
        await pool.execute(
          "UPDATE auth_verifications SET attempts = attempts + 1 WHERE id = ?",
          [row.id]
        );

        return res.status(400).json({
          error: "INVALID_CODE"
        });
      }

      await pool.execute(
        "UPDATE auth_verifications SET verified_at = NOW() WHERE id = ?",
        [row.id]
      );

      const verificationToken = jwt.sign(
        {
          typ: "verified_contact",
          vid: row.id,
          purpose: "register",
          contact: contact.value,
          username
        },
        jwtSecret,
        { expiresIn: "10m" }
      );

      res.json({
        ok: true,
        verificationToken
      });

    } catch (error) {
      next(error);
    }
  });

  router.post("/register/complete", async (req, res, next) => {
    try {
      const verificationToken = String(
        req.body.verificationToken || ""
      );

      const password = String(req.body.password || "");

      if (password.length < 8 || password.length > 128) {
        return res.status(400).json({
          error: "PASSWORD_RULE"
        });
      }

      let proof;

      try {
        proof = jwt.verify(verificationToken, jwtSecret);
      } catch {
        return res.status(400).json({
          error: "VERIFICATION_EXPIRED"
        });
      }

      if (
        proof.typ !== "verified_contact" ||
        proof.purpose !== "register"
      ) {
        return res.status(400).json({
          error: "INVALID_VERIFICATION_TOKEN"
        });
      }

      const [challenges] = await pool.execute(
        `SELECT id, contact, contact_type, username,
                verified_at, consumed_at, expires_at
         FROM auth_verifications
         WHERE id = ?
         LIMIT 1`,
        [proof.vid]
      );

      const challenge = challenges[0];

      if (
        !challenge ||
        !challenge.verified_at ||
        challenge.consumed_at ||
        new Date(challenge.expires_at).getTime() <= Date.now() ||
        challenge.contact !== proof.contact ||
        challenge.username !== proof.username
      ) {
        return res.status(400).json({
          error: "VERIFICATION_EXPIRED"
        });
      }

      const [existing] = await pool.execute(
        "SELECT id FROM users WHERE username = ? OR " +
          challenge.contact_type +
          " = ? LIMIT 1",
        [challenge.username, challenge.contact]
      );

      if (existing.length) {
        return res.status(409).json({
          error: "ACCOUNT_ALREADY_EXISTS"
        });
      }

      const hash = await bcrypt.hash(password, 12);

      const [created] = await pool.execute(
        `INSERT INTO users
         (username, display_name, password_hash, email, phone, is_verified)
         VALUES (?, ?, ?, ?, ?, 1)`,
        [
          challenge.username,
          challenge.username,
          hash,
          challenge.contact_type === "email"
            ? challenge.contact
            : null,
          challenge.contact_type === "phone"
            ? challenge.contact
            : null
        ]
      );

      await pool.execute(
        "UPDATE auth_verifications SET consumed_at = NOW() WHERE id = ?",
        [challenge.id]
      );

      const user = {
        id: created.insertId,
        username: challenge.username,
        displayName: challenge.username,
        authVersion: 0
      };

      res.status(201).json({
        token: makeToken(user),
        user: {
          id: user.id,
          username: user.username,
          displayName: user.displayName
        }
      });

    } catch (error) {
      if (error.code === "ER_DUP_ENTRY") {
        return res.status(409).json({
          error: "ACCOUNT_ALREADY_EXISTS"
        });
      }

      next(error);
    }
  });

  router.post("/login", async (req, res, next) => {
    try {
      const identifier = String(
        req.body.identifier || req.body.username || ""
      ).trim();

      const password = String(req.body.password || "");

      if (!identifier || !password) {
        return res.status(400).json({
          error: "MISSING_CREDENTIALS"
        });
      }

      const normalized = identifier.toLowerCase();

      const [rows] = await pool.execute(
        `SELECT id, username, display_name, password_hash, auth_version
         FROM users
         WHERE username = ? OR email = ? OR phone = ?
         LIMIT 1`,
        [
          normalized,
          normalized,
          identifier.replace(/[()\s-]/g, "")
        ]
      );

      if (
        !rows.length ||
        !(await bcrypt.compare(password, rows[0].password_hash))
      ) {
        return res.status(401).json({
          error: "INVALID_CREDENTIALS"
        });
      }

      const row = rows[0];

      const user = {
        id: row.id,
        username: row.username,
        displayName: row.display_name,
        authVersion: Number(row.auth_version || 0)
      };

      res.json({
        token: makeToken(user),
        user: {
          id: user.id,
          username: user.username,
          displayName: user.displayName
        }
      });

    } catch (error) {
      next(error);
    }
  });

  router.post("/password/reset/start", async (req, res, next) => {
    try {
      const contact = normalizeContact(req.body.contact);

      if (!contact) {
        return res.status(400).json({
          error: "INVALID_CONTACT"
        });
      }

      const field = contact.type;

      const [users] = await pool.execute(
        "SELECT id FROM users WHERE " +
          field +
          " = ? AND is_verified = 1 LIMIT 1",
        [contact.value]
      );

      if (users.length) {
        await sendVerification(pool, contact, "reset");
      }

      res.json({
        ok: true,
        message: "Если аккаунт существует, код будет отправлен."
      });

    } catch (error) {
      next(error);
    }
  });

  router.post("/password/reset/verify", async (req, res, next) => {
    try {
      const contact = normalizeContact(req.body.contact);
      const code = String(req.body.code || "").trim();

      if (!contact || !/^\d{6}$/.test(code)) {
        return res.status(400).json({
          error: "INVALID_VERIFICATION_DATA"
        });
      }

      const [rows] = await pool.execute(
        `SELECT id, code_hash, attempts, expires_at
         FROM auth_verifications
         WHERE contact = ?
           AND purpose = 'reset'
           AND consumed_at IS NULL
         ORDER BY id DESC
         LIMIT 1`,
        [contact.value]
      );

      if (!rows.length) {
        return res.status(400).json({
          error: "CODE_NOT_FOUND_OR_EXPIRED"
        });
      }

      const row = rows[0];

      if (Number(row.attempts) >= MAX_CODE_ATTEMPTS) {
        return res.status(429).json({
          error: "TOO_MANY_CODE_ATTEMPTS"
        });
      }

      if (new Date(row.expires_at).getTime() <= Date.now()) {
        return res.status(400).json({
          error: "CODE_EXPIRED"
        });
      }

      if (!safeEqualHex(row.code_hash, codeDigest(code))) {
        await pool.execute(
          "UPDATE auth_verifications SET attempts = attempts + 1 WHERE id = ?",
          [row.id]
        );

        return res.status(400).json({
          error: "INVALID_CODE"
        });
      }

      await pool.execute(
        "UPDATE auth_verifications SET verified_at = NOW() WHERE id = ?",
        [row.id]
      );

      const verificationToken = jwt.sign(
        {
          typ: "verified_contact",
          vid: row.id,
          purpose: "reset",
          contact: contact.value
        },
        jwtSecret,
        { expiresIn: "10m" }
      );

      res.json({
        ok: true,
        verificationToken
      });

    } catch (error) {
      next(error);
    }
  });

  router.post("/password/reset/complete", async (req, res, next) => {
    try {
      const verificationToken = String(
        req.body.verificationToken || ""
      );

      const password = String(req.body.password || "");

      if (password.length < 8 || password.length > 128) {
        return res.status(400).json({
          error: "PASSWORD_RULE"
        });
      }

      let proof;

      try {
        proof = jwt.verify(verificationToken, jwtSecret);
      } catch {
        return res.status(400).json({
          error: "VERIFICATION_EXPIRED"
        });
      }

      if (
        proof.typ !== "verified_contact" ||
        proof.purpose !== "reset"
      ) {
        return res.status(400).json({
          error: "INVALID_VERIFICATION_TOKEN"
        });
      }

      const [challenges] = await pool.execute(
        `SELECT id, contact, verified_at, consumed_at, expires_at
         FROM auth_verifications
         WHERE id = ? AND purpose = 'reset'
         LIMIT 1`,
        [proof.vid]
      );

      const challenge = challenges[0];

      if (
        !challenge ||
        !challenge.verified_at ||
        challenge.consumed_at ||
        challenge.contact !== proof.contact ||
        new Date(challenge.expires_at).getTime() <= Date.now()
      ) {
        return res.status(400).json({
          error: "VERIFICATION_EXPIRED"
        });
      }

      const [users] = await pool.execute(
        "SELECT id FROM users WHERE email = ? OR phone = ? LIMIT 1",
        [proof.contact, proof.contact]
      );

      if (!users.length) {
        return res.status(400).json({
          error: "ACCOUNT_NOT_FOUND"
        });
      }

      const hash = await bcrypt.hash(password, 12);

      await pool.execute(
        `UPDATE users
         SET password_hash = ?, auth_version = auth_version + 1
         WHERE id = ?`,
        [hash, users[0].id]
      );

      await pool.execute(
        "UPDATE auth_verifications SET consumed_at = NOW() WHERE id = ?",
        [challenge.id]
      );

      res.json({ ok: true });

    } catch (error) {
      next(error);
    }
  });

  return router;
}

async function ensureAuthSchema(pool) {
  const columns = [
    ["email", "VARCHAR(254) NULL"],
    ["phone", "VARCHAR(20) NULL"],
    ["is_verified", "TINYINT(1) NOT NULL DEFAULT 0"],
    ["auth_version", "INT UNSIGNED NOT NULL DEFAULT 0"]
  ];

  for (const [name, definition] of columns) {
    const [found] = await pool.execute(
      `SELECT COLUMN_NAME
       FROM INFORMATION_SCHEMA.COLUMNS
       WHERE TABLE_SCHEMA = DATABASE()
         AND TABLE_NAME = 'users'
         AND COLUMN_NAME = ?`,
      [name]
    );

    if (!found.length) {
      await pool.query(
        "ALTER TABLE users ADD COLUMN " + name + " " + definition
      );
    }
  }

  const indexes = [
    ["uq_users_email", "email"],
    ["uq_users_phone", "phone"]
  ];

  for (const [indexName, column] of indexes) {
    const [found] = await pool.execute(
      `SELECT INDEX_NAME
       FROM INFORMATION_SCHEMA.STATISTICS
       WHERE TABLE_SCHEMA = DATABASE()
         AND TABLE_NAME = 'users'
         AND INDEX_NAME = ?`,
      [indexName]
    );

    if (!found.length) {
      await pool.query(
        "ALTER TABLE users ADD UNIQUE INDEX " +
          indexName +
          " (" +
          column +
          ")"
      );
    }
  }

  await pool.query(`
    CREATE TABLE IF NOT EXISTS auth_verifications (
      id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
      contact VARCHAR(254) NOT NULL,
      contact_type ENUM('email','phone') NOT NULL,
      username VARCHAR(32) NULL,
      purpose ENUM('register','reset') NOT NULL,
      code_hash CHAR(64) NOT NULL,
      attempts TINYINT UNSIGNED NOT NULL DEFAULT 0,
      expires_at DATETIME NOT NULL,
      verified_at DATETIME NULL,
      consumed_at DATETIME NULL,
      created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
      INDEX idx_auth_verifications_lookup (contact, purpose, id),
      INDEX idx_auth_verifications_created (created_at)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
  `);
}

module.exports = {
  createAuthRouter,
  ensureAuthSchema
};