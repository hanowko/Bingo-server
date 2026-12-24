const test = require("node:test");
const assert = require("node:assert/strict");
const express = require("express");
const fs = require("node:fs/promises");
const path = require("node:path");
const media = require("../performance");
let sharp;
try { sharp = require("sharp"); } catch {}

test("serve bounded WebP variants, preserve originals and gzip JSON", async t => {
  const dir = await fs.mkdtemp(path.join(require("node:os").tmpdir(), "bingo-"));
  t.after(() => fs.rm(dir, {recursive:true,force:true}));
  const app = express();
  media.install(app, dir);
  app.use("/uploads", express.static(dir));
  app.get("/api/data", (_, res) => res.json({text:"a".repeat(4096)}));
  const server = app.listen(0, "127.0.0.1");
  t.after(() => server.close());
  await require("node:events").once(server, "listening");
  const url = "http://127.0.0.1:" + server.address().port;
  const response = await fetch(url + "/api/data");
  assert.ok(response.headers.get("x-request-id"));
  assert.equal(response.headers.get("content-encoding"), "gzip");
  assert.equal((await response.json()).text.length, 4096);
  if (!sharp) return;
  const name = "1-avatar-" + require("node:crypto").randomUUID() + ".png";
  const source = path.join(dir,name);
  const image = url + "/uploads/" + name;
  await sharp({create:{width:960,height:960,channels:3,background:"red"}}).png().toFile(source);
  const preview = await fetch(image + "?w=128");
  assert.equal(preview.headers.get("content-type"),"image/webp");
  const result = await sharp(Buffer.from(await preview.arrayBuffer())).metadata();
  assert.equal(result.width,128);
  assert.equal((await fetch(image + "?w=555")).headers.get("content-type"),"image/png");
  assert.equal(media.prepare(source,555),null);
  await media.removeVariants(source);
  assert.deepEqual(await fs.readdir(dir),[name]);
});
