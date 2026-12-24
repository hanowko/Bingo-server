"use strict";

const fs = require("node:fs/promises");
const path = require("node:path");
const { randomUUID } = require("node:crypto");

let sharp;
try {
  sharp = require("sharp");
  sharp.cache(false);
  sharp.concurrency(1);
} catch {
  sharp = null;
}

const sizes = { avatar: [128, 512], cover: [480, 1280] };
const jobs = new Map();

function widths(name) {
  const match = /^\d+-(avatar|cover)-[a-f0-9-]{36}\.(png|jpe?g|webp)$/.exec(name);
  return match ? sizes[match[1]] : [];
}

function prepare(source, width) {
  if (!sharp || !widths(path.basename(source)).includes(width)) return null;
  const output = source + "." + width + ".webp";
  if (jobs.has(output)) return jobs.get(output);
  if (jobs.size >= 4) return null;
  const job = (async () => {
    const temp = path.join(path.dirname(source), "." + randomUUID());
    try {
      await fs.access(source);
      try {
        await fs.access(output);
        return output;
      } catch (e) {
        if (e.code !== "ENOENT") throw e;
      }
      await sharp(source, { limitInputPixels: 16000000 })
        .rotate().resize({ width, withoutEnlargement: true })
        .webp({ quality: 81 }).toFile(temp);
      await fs.rename(temp, output);
      try {
        await fs.access(source);
      } catch (e) {
        await fs.unlink(output).catch(() => {});
        throw e;
      }
      return output;
    } catch (e) {
      await fs.unlink(temp).catch(() => {});
      if (e.code !== "ENOENT") console.warn("[Bingo] Preview generation failed");
      return null;
    } finally {
      jobs.delete(output);
    }
  })();
  jobs.set(output, job);
  return job;
}

function warm(source) {
  for (const width of widths(path.basename(source))) prepare(source, width);
}

async function removeVariants(source) {
  await Promise.all(widths(path.basename(source)).map(width =>
    fs.rm(source + "." + width + ".webp", { force: true })));
}

function install(app, dir) {
  let compress;
  try {
    compress = require("compression")({ threshold: 1024, level: 4 });
  } catch {
    compress = null;
  }
  console.info("[Bingo] 1.3.5 webp=" + !!sharp + " gzip=" + !!compress);
  app.use("/api", (req, res, next) => {
    const start = performance.now();
    const id = randomUUID();
    res.set("X-Request-Id", id);
    res.on("finish", () => {
      const ms = Math.round(performance.now() - start);
      if (ms >= 700 || res.statusCode >= 400) {
        const route = typeof req.route?.path === "string" ? req.route.path : "unknown";
        console.info("[Bingo] API", id, req.method, route, res.statusCode, ms + "ms");
      }
    });
    if (compress && req.method === "GET") return compress(req, res, next);
    next();
  });
  app.get("/uploads/:file", async (req, res, next) => {
    const name = req.params.file;
    const width = Number(req.query.w);
    if (!widths(name).includes(width)) return next();
    const preview = await prepare(path.join(dir, name), width);
    if (!preview) return next();
    res.sendFile(preview, { maxAge: "7d", immutable: true }, err => {
      if (err) next(err);
    });
  });
}

module.exports = { install, warm, prepare, removeVariants, widths };
