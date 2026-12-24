const express = require("express");
const bcrypt = require("bcryptjs");
const crypto = require("crypto");
const jwt = require("jsonwebtoken");
const nodemailer = require("nodemailer");

const CODE_TTL_MINUTES = 10;
const MAX_SENDS_PER_WINDOW = 5;
const MAX_CODE_ATTEMPTS = 5;
const RATE_WINDOW_MS = 15 * 60 * 1000;

function httpError(message, status = 400) {
  return Object.assign(
    new Error(message),
    { status }
  );
}

function createRateLimiter({
  max,
  windowMs = RATE_WINDOW_MS,
  errorCode = "RATE_LIMITED",
}) {
  const buckets = new Map();

  return function rateLimit(req, res, next) {
    const now = Date.now();

    const key = String(
      req.ip ||
      req.socket?.remoteAddress ||
      "unknown"
    );

    let bucket = buckets.get(key);

    if (!bucket || bucket.resetAt <= now) {
      bucket = {
        count: 0,
        resetAt: now + windowMs,
      };
    }

    bucket.count += 1;
    buckets.set(key, bucket);

    // Удаляем просроченные записи, если карта разрослась.
    if (buckets.size > 5000) {
      for (const [storedKey, storedBucket] of buckets) {
        if (storedBucket.resetAt <= now) {
          buckets.delete(storedKey);
        }
      }
    }

    if (bucket.count > max) {
      const retryAfter = Math.max(
        1,
        Math.ceil((bucket.resetAt - now) / 1000)
      );

      res.set("Retry-After", String(retryAfter));

      return res.status(429).json({
        error: errorCode,
        retryAfterSeconds: retryAfter,
      });
    }

    return next();
  };
}

const loginRateLimit = createRateLimiter({
  max: 10,
  errorCode: "LOGIN_RATE_LIMIT",
});

const sendCodeRateLimit = createRateLimiter({
  max: 5,
  errorCode: "CODE_RATE_LIMIT",
});

const verifyCodeRateLimit = createRateLimiter({
  max: 10,
  errorCode: "TOO_MANY_CODE_ATTEMPTS",
});

const completeRateLimit = createRateLimiter({
  max: 10,
  errorCode: "RATE_LIMITED",
});

function normalizeContact(raw) {
  const value = String(raw || "").trim();

  if (value.includes("@")) {
    const email = value.toLowerCase();

    if (
      !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email) ||
      email.length > 254
    ) {
      return null;
    }

    return {
      type: "email",
      value: email,
    };
  }

  const phone = value.replace(/[()\s-]/g, "");

  if (!/^\+[1-9]\d{7,14}$/.test(phone)) {
    return null;
  }

  return {
    type: "phone",
    value: phone,
  };
}

function codeDigest(code) {
  const secret =
    process.env.OTP_SECRET ||
    process.env.JWT_SECRET;

  if (!secret || secret.length < 32) {
    throw httpError(
      "OTP_SECRET_NOT_CONFIGURED",
      503
    );
  }

  return crypto
    .createHmac("sha256", secret)
    .update(code)
    .digest("hex");
}

function safeEqualHex(leftValue, rightValue) {
  const leftText = String(leftValue);
  const rightText = String(rightValue);

  if (
    !/^[0-9a-f]{64}$/i.test(leftText) ||
    !/^[0-9a-f]{64}$/i.test(rightText)
  ) {
    return false;
  }

  const left = Buffer.from(leftText, "hex");
  const right = Buffer.from(rightText, "hex");

  return (
    left.length === right.length &&
    crypto.timingSafeEqual(left, right)
  );
}

function getMailTransporter() {
  const host = process.env.SMTP_HOST;
  const port = Number(process.env.SMTP_PORT || 587);
  const user = process.env.SMTP_USER;
  const pass = process.env.SMTP_PASS;

  if (
    !host ||
    !user ||
    !pass ||
    !process.env.EMAIL_FROM
  ) {
    throw httpError(
      "EMAIL_DELIVERY_NOT_CONFIGURED",
      503
    );
  }

  if (
    !Number.isInteger(port) ||
    port < 1 ||
    port > 65535
  ) {
    throw httpError(
      "INVALID_SMTP_PORT",
      500
    );
  }

  return nodemailer.createTransport({
    host,
    port,
    secure: port === 465,
    auth: {
      user,
      pass: pass.replace(/\s/g, ""),
    },
    connectionTimeout: 15000,
    greetingTimeout: 15000,
    socketTimeout: 20000,
  });
}

async function sendEmailCode(contact, code, purpose) {
  const transporter = getMailTransporter();

  const isRegistration = purpose === "register";

  const subject = isRegistration
    ? "Подтверждение регистрации Bingo"
    : "Восстановление пароля Bingo";

  const heading = isRegistration
    ? "Подтверждение регистрации"
    : "Восстановление пароля";

  const requestText = isRegistration
    ? "Вы запросили регистрацию в Bingo."
    : "Вы запросили восстановление пароля Bingo.";

  const text = [
    "Здравствуйте!",
    "",
    requestText,
    "",
    "Ваш код подтверждения:",
    "",
    code,
    "",
    "Код действует 10 минут.",
    "",
    "Если вы не запрашивали этот код, просто проигнорируйте письмо.",
    "",
    "Команда Bingo",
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
          <p>${heading}</p>
          <div style="font-size:32px;font-weight:bold;letter-spacing:8px;padding:20px;background:#f3f3f3;text-align:center;border-radius:12px">
            ${code}
          </div>
          <p>Код действует 10 минут.</p>
          <p style="color:#777;font-size:13px">
            Если вы не запрашивали этот код, проигнорируйте письмо.
          </p>
          <p>Команда Bingo</p>
        </div>
      `,
    });

    // Не записываем email получателя в логи.
    console.log("[Bingo] Verification email sent.");
  } catch (error) {
    console.error("[Bingo] SMTP delivery failed:", {
      code: error.code,
      responseCode: error.responseCode,
      command: error.command,
    });

    throw httpError(
      "EMAIL_DELIVERY_FAILED",
      502
    );
  } finally {
    transporter.close();
  }
}

async function deliverCode(contact, code, purpose) {
  if (contact.type === "email") {
    await sendEmailCode(
      contact,
      code,
      purpose
    );

    return;
  }

  await require("./telegram").sendCode(contact.value, code, purpose);
}

async function sendVerification(
  pool,
  contact,
  purpose,
  username = null
) {
  const [recent] = await pool.execute(
    `SELECT COUNT(*) AS total
     FROM auth_verifications
     WHERE contact = ?
       AND purpose = ?
       AND created_at > DATE_SUB(NOW(), INTERVAL 15 MINUTE)`,
    [
      contact.value,
      purpose,
    ]
  );

  if (Number(recent[0].total) >= MAX_SENDS_PER_WINDOW) {
    throw httpError(
      "CODE_RATE_LIMIT",
      429
    );
  }

  const code = String(
    crypto.randomInt(0, 1000000)
  ).padStart(6, "0");

  // Предыдущий неиспользованный код становится недействительным.
  await pool.execute(
    `UPDATE auth_verifications
     SET consumed_at = NOW()
     WHERE contact = ?
       AND purpose = ?
       AND consumed_at IS NULL`,
    [
      contact.value,
      purpose,
    ]
  );

  const [inserted] = await pool.execute(
    `INSERT INTO auth_verifications
       (contact, contact_type, username, purpose, code_hash, expires_at)
     VALUES
       (?, ?, ?, ?, ?, DATE_ADD(NOW(), INTERVAL ? MINUTE))`,
    [
      contact.value,
      contact.type,
      username,
      purpose,
      codeDigest(code),
      CODE_TTL_MINUTES,
    ]
  );

  try {
    await deliverCode(
      contact,
      code,
      purpose
    );
  } catch (error) {
    await pool.execute(
      `UPDATE auth_verifications
       SET consumed_at = NOW()
       WHERE id = ?`,
      [inserted.insertId]
    );

    throw error;
  }
}

async function verifyCode(
  pool,
  {
    contact,
    username = null,
    purpose,
    code,
  }
) {
  const connection = await pool.getConnection();

  try {
    await connection.beginTransaction();

    const hasUsername = username !== null;

    const query = `
      SELECT
        id,
        code_hash,
        attempts,
        expires_at,
        CASE
          WHEN expires_at > NOW() THEN 1
          ELSE 0
        END AS is_valid
      FROM auth_verifications
      WHERE contact = ?
        ${hasUsername ? "AND username = ?" : ""}
        AND purpose = ?
        AND consumed_at IS NULL
      ORDER BY id DESC
      LIMIT 1
      FOR UPDATE
    `;

    const params = hasUsername
      ? [
          contact.value,
          username,
          purpose,
        ]
      : [
          contact.value,
          purpose,
        ];

    const [rows] = await connection.execute(
      query,
      params
    );

    if (!rows.length) {
      await connection.rollback();

      return {
        error: "CODE_NOT_FOUND_OR_EXPIRED",
        status: 400,
      };
    }

    const row = rows[0];

    if (Number(row.attempts) >= MAX_CODE_ATTEMPTS) {
      await connection.rollback();

      return {
        error: "TOO_MANY_CODE_ATTEMPTS",
        status: 429,
      };
    }

    // Срок действия сравнивается по времени самой базы данных.
    if (Number(row.is_valid) !== 1) {
      await connection.rollback();

      return {
        error: "CODE_EXPIRED",
        status: 400,
      };
    }

    const expectedHash = codeDigest(code);

    if (!safeEqualHex(row.code_hash, expectedHash)) {
      await connection.execute(
        `UPDATE auth_verifications
         SET attempts = attempts + 1
         WHERE id = ?`,
        [row.id]
      );

      await connection.commit();

      return {
        error: "INVALID_CODE",
        status: 400,
      };
    }

    await connection.execute(
      `UPDATE auth_verifications
       SET verified_at = NOW() ${purpose === 'login' ? ', consumed_at = NOW()' : ''}
       WHERE id = ?`,
      [row.id]
    );

    await connection.commit();

    return {
      row,
    };
  } catch (error) {
    try {
      await connection.rollback();
    } catch (_rollbackError) {
      // Транзакция могла уже завершиться.
    }

    throw error;
  } finally {
    connection.release();
  }
}

function makeVerificationToken(jwtSecret, claims) {
  return jwt.sign(
    claims,
    jwtSecret,
    {
      expiresIn: "10m",
    }
  );
}

function verifyRegistrationProof(token, jwtSecret) {
  let proof;

  try {
    proof = jwt.verify(
      token,
      jwtSecret
    );
  } catch (_error) {
    throw httpError(
      "VERIFICATION_EXPIRED",
      400
    );
  }

  if (
    proof.typ !== "verified_contact" ||
    proof.purpose !== "register"
  ) {
    throw httpError(
      "INVALID_VERIFICATION_TOKEN",
      400
    );
  }

  return proof;
}

function verifyResetProof(token, jwtSecret) {
  let proof;

  try {
    proof = jwt.verify(
      token,
      jwtSecret
    );
  } catch (_error) {
    throw httpError(
      "VERIFICATION_EXPIRED",
      400
    );
  }

  if (
    proof.typ !== "verified_contact" ||
    proof.purpose !== "reset"
  ) {
    throw httpError(
      "INVALID_VERIFICATION_TOKEN",
      400
    );
  }

  return proof;
}

function createAuthRouter(
  pool,
  jwtSecret,
  makeToken,
  io = null
) {
  const router = express.Router();

  // Начало регистрации.
  router.post(
    "/register/start",
    sendCodeRateLimit,
    async (req, res, next) => {
      try {
        const body = req.body || {};

        const username = String(
          body.nickname || ""
        ).trim().toLowerCase();

        const contact = normalizeContact(
          body.contact
        );

        if (!/^[a-z0-9_]{3,32}$/.test(username)) {
          return res.status(400).json({
            error: "INVALID_NICKNAME",
          });
        }

        if (!contact) {
          return res.status(400).json({
            error: "INVALID_CONTACT",
          });
        }

        const [existing] = await pool.execute(
          `SELECT id
           FROM users
           WHERE username = ?
              OR ${contact.type} = ?
           LIMIT 1`,
          [
            username,
            contact.value,
          ]
        );

        if (existing.length) {
          return res.status(409).json({
            error: "ACCOUNT_ALREADY_EXISTS",
          });
        }

        await sendVerification(
          pool,
          contact,
          "register",
          username
        );

        return res.json({
          ok: true,
          expiresInSeconds: CODE_TTL_MINUTES * 60,
        });
      } catch (error) {
        return next(error);
      }
    }
  );

  // Проверка кода регистрации.
  router.post(
    "/register/verify",
    verifyCodeRateLimit,
    async (req, res, next) => {
      try {
        const body = req.body || {};

        const username = String(
          body.nickname || ""
        ).trim().toLowerCase();

        const contact = normalizeContact(
          body.contact
        );

        const code = String(
          body.code || ""
        ).trim();

        if (
          !contact ||
          !/^[a-z0-9_]{3,32}$/.test(username) ||
          !/^\d{6}$/.test(code)
        ) {
          return res.status(400).json({
            error: "INVALID_VERIFICATION_DATA",
          });
        }

        const result = await verifyCode(
          pool,
          {
            contact,
            username,
            purpose: "register",
            code,
          }
        );

        if (result.error) {
          return res.status(result.status).json({
            error: result.error,
          });
        }

        const verificationToken = makeVerificationToken(
          jwtSecret,
          {
            typ: "verified_contact",
            vid: result.row.id,
            purpose: "register",
            contact: contact.value,
            username,
          }
        );

        return res.json({
          ok: true,
          verificationToken,
        });
      } catch (error) {
        return next(error);
      }
    }
  );

  // Завершение регистрации.
  router.post(
    "/register/complete",
    completeRateLimit,
    async (req, res, next) => {
      const connection = await pool
        .getConnection()
        .catch(next);

      if (!connection) return;

      try {
        const body = req.body || {};

        const verificationToken = String(
          body.verificationToken || ""
        );

        const password = String(
          body.password || ""
        );

        if (
          password.length < 8 ||
          password.length > 128
        ) {
          return res.status(400).json({
            error: "PASSWORD_RULE",
          });
        }

        const proof = verifyRegistrationProof(
          verificationToken,
          jwtSecret
        );

        await connection.beginTransaction();

        const [challenges] = await connection.execute(
          `SELECT
             id,
             contact,
             contact_type,
             username,
             verified_at,
             consumed_at,
             expires_at,
             CASE
               WHEN expires_at > NOW() THEN 1
               ELSE 0
             END AS is_valid
           FROM auth_verifications
           WHERE id = ?
           LIMIT 1
           FOR UPDATE`,
          [proof.vid]
        );

        const challenge = challenges[0];

        if (
          !challenge ||
          !challenge.verified_at ||
          challenge.consumed_at ||
          Number(challenge.is_valid) !== 1 ||
          challenge.contact !== proof.contact ||
          challenge.username !== proof.username
        ) {
          await connection.rollback();

          return res.status(400).json({
            error: "VERIFICATION_EXPIRED",
          });
        }

        const [existing] = await connection.execute(
          `SELECT id
           FROM users
           WHERE username = ?
              OR ${challenge.contact_type} = ?
           LIMIT 1`,
          [
            challenge.username,
            challenge.contact,
          ]
        );

        if (existing.length) {
          await connection.rollback();

          return res.status(409).json({
            error: "ACCOUNT_ALREADY_EXISTS",
          });
        }

        const hash = await bcrypt.hash(
          password,
          12
        );

        const accountUid = crypto.randomBytes(16).toString("hex");
        const [created] = await connection.execute(
          `INSERT INTO users
             (
               username,
               display_name,
               password_hash,
               email,
               phone,
               is_verified,
               auth_version, account_uid
             )
           VALUES (?, ?, ?, ?, ?, 1, 0, ?)`,
          [
            challenge.username,
            challenge.username,
            hash,
            challenge.contact_type === "email"
              ? challenge.contact
              : null,
            challenge.contact_type === "phone"
              ? challenge.contact
              : null,
            accountUid,
          ]
        );

        await connection.execute(
          `UPDATE auth_verifications
           SET consumed_at = NOW()
           WHERE id = ?`,
          [challenge.id]
        );

        await connection.commit();

        const user = {
          id: created.insertId,
          accountUid,
          username: challenge.username,
          displayName: challenge.username,
          authVersion: 0,
        };

        return res.status(201).json({
          token: makeToken(user),
          user: {
            id: user.id,
            username: user.username,
            displayName: user.displayName,
          },
        });
      } catch (error) {
        try {
          await connection.rollback();
        } catch (_rollbackError) {
          // Транзакция могла уже завершиться.
        }

        if (error.code === "ER_DUP_ENTRY") {
          return res.status(409).json({
            error: "ACCOUNT_ALREADY_EXISTS",
          });
        }

        return next(error);
      } finally {
        connection.release();
      }
    }
  );

  // Вход по никнейму, email или телефону.
  router.post(
    "/login",
    loginRateLimit,
    async (req, res, next) => {
      try {
        const body = req.body || {};

        const identifier = String(
          body.identifier ||
          body.username ||
          ""
        ).trim();

        const password = String(
          body.password || ""
        );

        if (!identifier || !password) {
          return res.status(400).json({
            error: "MISSING_CREDENTIALS",
          });
        }

        if (password.length > 128) {
          return res.status(400).json({
            error: "PASSWORD_RULE",
          });
        }

        const contact = normalizeContact(identifier);
        const field = contact?.type ?? "username";
        const value = contact?.value ?? identifier.toLowerCase();
        if (!contact && !/^[a-z0-9_]{3,32}$/.test(value)) {
          return res.status(401).json({ error: "INVALID_CREDENTIALS" });
        }
        // Match one identifier type only. Reject collation aliases and ambiguity.
        const [rows] = await pool.execute(
          `SELECT id, username, display_name, password_hash, auth_version, account_uid,
                  ${field} AS matched_identifier
           FROM users WHERE ${field} = ? LIMIT 2`,
          [value]
        );

        if (
          rows.length !== 1 || rows[0].matched_identifier !== value ||
          !(await bcrypt.compare(
            password,
            rows[0].password_hash
          ))
        ) {
          return res.status(401).json({
            error: "INVALID_CREDENTIALS",
          });
        }

        const row = rows[0];

        const user = {
          id: row.id,
          username: row.username,
          displayName: row.display_name,
          accountUid: row.account_uid,
          authVersion: Number(row.auth_version),
        };

        return res.json({
          token: makeToken(user),
          user: {
            id: user.id,
            username: user.username,
            displayName: user.displayName,
          },
        });
      } catch (error) {
        return next(error);
      }
    }
  );

  // Bind login codes to this account and session generation. Never reuse
  // a registration or reset challenge to create a session.
  async function phoneAccount(contact) {
    if (contact?.type !== "phone") throw httpError("INVALID_CONTACT");
    const [rows] = await pool.execute(
      "SELECT id, username, display_name, auth_version, account_uid FROM users WHERE phone = ? AND is_verified = 1 LIMIT 1",
      [contact.value]
    );
    return rows[0];
  }

  function accountScope(row) {
    return crypto.createHash("sha256").update(row.account_uid + ":" + row.auth_version).digest("hex").slice(0, 32);
  }

  router.post("/login/telegram/start", sendCodeRateLimit, async (req, res, next) => {
    try {
      const contact = normalizeContact(req.body?.contact);
      const account = await phoneAccount(contact);
      if (account) {
        try {
          await sendVerification(pool, contact, "login", accountScope(account));
        } catch (error) {
          // Keep the response identical for unknown and unlinked numbers.
          if (error.message !== "TELEGRAM_ACCOUNT_NOT_LINKED") throw error;
        }
      }
      return res.json({ ok: true, expiresInSeconds: CODE_TTL_MINUTES * 60 });
    } catch (error) {
      return next(error);
    }
  });

  router.post("/login/telegram/verify", verifyCodeRateLimit, async (req, res, next) => {
    try {
      const contact = normalizeContact(req.body?.contact);
      const code = String(req.body?.code ?? "").trim();
      if (!/^\d{6}$/.test(code)) throw httpError("INVALID_CODE");
      const account = await phoneAccount(contact);
      if (!account) throw httpError("CODE_NOT_FOUND_OR_EXPIRED");
      const result = await verifyCode(pool, {
        contact, code, purpose: "login", username: accountScope(account),
      });
      if (result.error) throw httpError(result.error, result.status);
      const user = {
        id: account.id,
        username: account.username,
        displayName: account.display_name,
      };
      return res.json({
        token: makeToken({ ...user, accountUid: account.account_uid, authVersion: Number(account.auth_version) }),
        user,
      });
    } catch (error) {
      return next(error);
    }
  });

  // Запрос кода восстановления пароля.
  router.post(
    "/password/reset/start",
    sendCodeRateLimit,
    async (req, res, next) => {
      try {
        const contact = normalizeContact(
          (req.body || {}).contact
        );

        if (!contact) {
          return res.status(400).json({
            error: "INVALID_CONTACT",
          });
        }

        const [users] = await pool.execute(
          `SELECT id, account_uid
           FROM users
           WHERE BINARY ${contact.type} = BINARY ?
             AND is_verified = 1
           LIMIT 1`,
          [contact.value]
        );

        if (users.length) {
          await sendVerification(
            pool,
            contact,
            "reset",
            users[0].account_uid
          );
        }

        // Не раскрываем, существует ли аккаунт.
        return res.json({
          ok: true,
          message: "Если аккаунт существует, код будет отправлен.",
        });
      } catch (error) {
        return next(error);
      }
    }
  );

  // Проверка кода восстановления.
  router.post(
    "/password/reset/verify",
    verifyCodeRateLimit,
    async (req, res, next) => {
      try {
        const body = req.body || {};

        const contact = normalizeContact(
          body.contact
        );

        const code = String(
          body.code || ""
        ).trim();

        if (
          !contact ||
          !/^\d{6}$/.test(code)
        ) {
          return res.status(400).json({
            error: "INVALID_VERIFICATION_DATA",
          });
        }

        const [owners] = await pool.execute(
          `SELECT account_uid FROM users WHERE BINARY ${contact.type} = BINARY ? AND is_verified = 1 LIMIT 2`,
          [contact.value]
        );
        if (owners.length !== 1) throw httpError("CODE_NOT_FOUND_OR_EXPIRED");
        const result = await verifyCode(
          pool,
          {
            contact,
            username: owners[0].account_uid,
            purpose: "reset",
            code,
          }
        );

        if (result.error) {
          return res.status(result.status).json({
            error: result.error,
          });
        }

        const verificationToken = makeVerificationToken(
          jwtSecret,
          {
            typ: "verified_contact",
            vid: result.row.id,
            purpose: "reset",
            accountUid: owners[0].account_uid,
            contact: contact.value,
          }
        );

        return res.json({
          ok: true,
          verificationToken,
        });
      } catch (error) {
        return next(error);
      }
    }
  );

  // Установка нового пароля и отзыв предыдущих сессий.
  router.post(
    "/password/reset/complete",
    completeRateLimit,
    async (req, res, next) => {
      const connection = await pool
        .getConnection()
        .catch(next);

      if (!connection) return;

      try {
        const body = req.body || {};

        const verificationToken = String(
          body.verificationToken || ""
        );

        const password = String(
          body.password || ""
        );

        if (
          password.length < 8 ||
          password.length > 128
        ) {
          return res.status(400).json({
            error: "PASSWORD_RULE",
          });
        }

        const proof = verifyResetProof(
          verificationToken,
          jwtSecret
        );

        await connection.beginTransaction();

        const [challenges] = await connection.execute(
          `SELECT
             id,
             contact, username,
             verified_at,
             consumed_at,
             expires_at,
             CASE
               WHEN expires_at > NOW() THEN 1
               ELSE 0
             END AS is_valid
           FROM auth_verifications
           WHERE id = ?
             AND purpose = 'reset'
           LIMIT 1
           FOR UPDATE`,
          [proof.vid]
        );

        const challenge = challenges[0];

        if (
          !challenge ||
          !challenge.verified_at ||
          challenge.consumed_at ||
          Number(challenge.is_valid) !== 1 ||
          !proof.accountUid || challenge.username !== proof.accountUid || challenge.contact !== proof.contact
        ) {
          await connection.rollback();

          return res.status(400).json({
            error: "VERIFICATION_EXPIRED",
          });
        }

        const [users] = await connection.execute(
          `SELECT id
           FROM users
           WHERE account_uid = ? AND (BINARY email = BINARY ? OR phone = ?)
           LIMIT 1
           FOR UPDATE`,
          [
            proof.accountUid,
            proof.contact,
            proof.contact,
          ]
        );

        if (!users.length) {
          await connection.rollback();

          return res.status(400).json({
            error: "ACCOUNT_NOT_FOUND",
          });
        }

        const hash = await bcrypt.hash(
          password,
          12
        );

        await connection.execute(
          `UPDATE users
           SET
             password_hash = ?,
             auth_version = auth_version + 1
           WHERE id = ?`,
          [
            hash,
            users[0].id,
          ]
        );

        await connection.execute(
          `UPDATE auth_verifications
           SET consumed_at = NOW()
           WHERE id = ?`,
          [challenge.id]
        );

        await connection.commit();

        // Отключаем все активные соединения пользователя.
        if (io) {
          io.in(`user:${users[0].id}`).disconnectSockets(true);
        }

        return res.json({
          ok: true,
        });
      } catch (error) {
        try {
          await connection.rollback();
        } catch (_rollbackError) {
          // Транзакция могла уже завершиться.
        }

        return next(error);
      } finally {
        connection.release();
      }
    }
  );

  return router;
}

async function ensureAuthSchema(pool) {
  const columns = [
    ["email", "VARCHAR(254) NULL"],
    ["phone", "VARCHAR(20) NULL"],
    ["is_verified", "TINYINT(1) NOT NULL DEFAULT 0"],
    ["auth_version", "INT UNSIGNED NOT NULL DEFAULT 0"],
    ["account_uid", "CHAR(32) CHARACTER SET ascii COLLATE ascii_bin NULL"],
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
        `ALTER TABLE users
         ADD COLUMN ${name} ${definition}`
      );
    }
  }

  // Backfill each account once, even after an interrupted migration.
  const [unbound] = await pool.query("SELECT id FROM users WHERE account_uid IS NULL");
  for (const row of unbound) {
    await pool.execute(
      "UPDATE users SET account_uid = ? WHERE id = ? AND account_uid IS NULL",
      [crypto.randomBytes(16).toString("hex"), row.id]
    );
  }

  const indexes = [
    ["uq_users_account_uid", "account_uid"],
    ["uq_users_email", "email"],
    ["uq_users_phone", "phone"],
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
        `ALTER TABLE users
         ADD UNIQUE INDEX ${indexName} (${column})`
      );
    }
  }

  await pool.query(`
    CREATE TABLE IF NOT EXISTS auth_verifications (
      id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
      contact VARCHAR(254) NOT NULL,
      contact_type ENUM('email','phone') NOT NULL,
      username VARCHAR(32) NULL,
      purpose ENUM('register','reset','login') NOT NULL,
      code_hash CHAR(64) NOT NULL,
      attempts TINYINT UNSIGNED NOT NULL DEFAULT 0,
      expires_at DATETIME NOT NULL,
      verified_at DATETIME NULL,
      consumed_at DATETIME NULL,
      created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,

      INDEX idx_auth_verifications_lookup
        (contact, purpose, id),

      INDEX idx_auth_verifications_created
        (created_at)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
  `);
  if (unbound.length) {
    const [[audit]] = await pool.query(
      "SELECT COUNT(*) AS accounts, COUNT(DISTINCT account_uid) AS bindings FROM users"
    );
    if (Number(audit.bindings) !== Number(audit.accounts)) {
      throw new Error("ACCOUNT_BINDING_MIGRATION_FAILED");
    }
  }

  try {
    // A dashboard can lose the migration log on restart. Recheck a bounded
    // sample without reading messages or logging user identifiers.
    const [[identity]] = await pool.query(`
      SELECT COUNT(*) AS accounts, COUNT(DISTINCT u.account_uid) AS bindings,
        COUNT(v.id) AS linked,
        COUNT(CASE WHEN v.username <> u.username THEN 1 END) AS renamed,
        COUNT(CASE WHEN alt.id IS NOT NULL THEN 1 END) AS reassigned,
        COUNT(CASE WHEN alias_user.id IS NOT NULL THEN 1 END) AS display_aliases
      FROM (SELECT id, username, display_name, account_uid, email, phone
            FROM users ORDER BY id DESC LIMIT 100) u
      LEFT JOIN auth_verifications v ON v.id = (
        SELECT MAX(r.id) FROM auth_verifications r
        WHERE r.purpose = 'register' AND r.consumed_at IS NOT NULL
          AND r.verified_at IS NOT NULL
          AND ((r.contact_type = 'email' AND BINARY r.contact = BINARY u.email)
            OR (r.contact_type = 'phone' AND r.contact = u.phone))
      )
      LEFT JOIN users alt ON alt.username = v.username AND alt.id <> u.id
      LEFT JOIN users alias_user ON alias_user.username = u.display_name AND alias_user.id <> u.id
    `);
    console.info("[Bingo] Binding totals " + JSON.stringify(identity));
  } catch (error) {
    console.warn("[Bingo] Binding totals unavailable", error.code);
  }
  const [purposeColumns] = await pool.query(
    "SHOW COLUMNS FROM auth_verifications LIKE 'purpose'"
  );
  if (purposeColumns[0]?.Type === "enum('register','reset')") {
    await pool.query(
      "ALTER TABLE auth_verifications MODIFY purpose ENUM('register','reset','login') NOT NULL"
    );
  }
}

module.exports = {
  createAuthRouter,
  ensureAuthSchema,
};
