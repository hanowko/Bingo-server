const test = require("node:test");
const assert = require("node:assert/strict");
const { mount } = require("../social");

for (const scope of ["home", "following", "popular", "saved"]) {
  test("feed query and pagination: " + scope, async () => {
    let getPosts;
    const app = {
      get(path, auth, fn) {
        if (path === "/api/posts") getPosts = fn;
      },
      post() {},
      put() {},
    };
    let query;
    mount(app, {
      async execute(sql, params) {
        query = { sql, params };
        return [[{ id: 21 }]];
      },
    }, () => {});
    let response;
    await getPosts(
      { user: { id: 7 }, params: {}, query: { scope, before: "22", beforeLikes: "4" } },
      { json(data) { response = data; } },
      (err) => { throw err; },
    );
    assert.deepEqual(response, { posts: [{ id: 21 }] });
    const { sql, params } = query;
    assert.equal(sql.match(/\?/g).length, params.length);
    assert.equal(params.at(-1), 22);
    assert.match(sql, /NOT EXISTS\s+.*kind='hide'/);
    assert.equal(sql.includes("AND EXISTS (SELECT 1 FROM reactions WHERE user_id=? AND post=p.id AND kind='save')"), scope === "saved");
    if (scope === "saved") assert.equal(params.at(-2), 7);
    if (scope === "popular") assert.deepEqual(params.slice(-3), [4, 4, 22]);
  });
}
