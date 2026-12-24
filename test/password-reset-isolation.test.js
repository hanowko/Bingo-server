const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const { sessionClaims, matchesAccount } = require("../session-binding");

test("reset changes only the bound account and invalidates only its prior session", async () => {
  const handlers = {}, output = {};
  const users = [1,2].map(id => ({
    id, username: "user"+id, email: "u"+id+"@example.org",
    account_uid: String(id).repeat(32), auth_version: 0, password_hash: "original"+id,
  }));
  const proof = {typ:"verified_contact", purpose:"reset", vid:5,
    accountUid:users[0].account_uid, contact:users[0].email};
  const challenge = {id:5, contact:proof.contact, username:proof.accountUid,
    verified_at:1, consumed_at:null, is_valid:1};
  const stubs = {
    express:{Router:()=>({post:(name,...fn)=>handlers[name]=fn.at(-1)})},
    bcryptjs:{compare:async (p,h)=>p===h, hash:async p=>p},
    jsonwebtoken:{verify:()=>proof}, crypto:require("node:crypto"),
  };
  vm.runInNewContext(fs.readFileSync(path.join(__dirname,"../auth.js"),"utf8"), {
    require:name=>stubs[name], module:output, Buffer,
  });
  const db = {
    getConnection:async()=>db,
    beginTransaction(){}, rollback(){}, commit(){}, release(){},
    async execute(sql,p) {
      if(sql.includes("FROM auth_verifications"))return [[challenge]];
      if(sql.includes("matched_identifier"))return [users.filter(u=>u.email===p[0]).map(u=>({...u,matched_identifier:u.email}))];
      if(sql.includes("FROM users")) {
        assert.match(sql,/WHERE account_uid = \?/);
        return [users.filter(u=>u.account_uid===p[0]&&u.email===p[1])];
      }
      if(sql.includes("UPDATE users")) {
        const owner=users.find(u=>u.id===p[1]);
        owner.password_hash=p[0];owner.auth_version++;
      } else if(sql.includes("UPDATE auth_verifications"))challenge.consumed_at=1;
      else throw Error("Unexpected query");
      return [{}];
    }
  };
  output.exports.createAuthRouter(db,"",sessionClaims);
  const run=(route,body)=>handlers[route]({body},{status(){return this;},json:d=>d},e=>{throw e;});
  const login=(user,password)=>run("/login",{identifier:user.email,password});
  const reset=()=>run("/password/reset/complete",{verificationToken:"test",password:"updated-password"});
  const [a,b]=await Promise.all(users.map(u=>login(u,u.password_hash)));
  challenge.username=users[1].account_uid;
  assert.ok((await reset()).error);
  assert.equal(challenge.consumed_at,null);
  challenge.username=users[0].account_uid;
  proof.accountUid=users[1].account_uid;
  assert.ok((await reset()).error);
  assert.equal(challenge.consumed_at,null);
  proof.accountUid=users[0].account_uid;
  assert.equal((await reset()).ok,true);
  assert.ok((await reset()).error);
  assert.ok((await login(users[0],"original1")).error);
  const fresh=await login(users[0],"updated-password");
  assert.equal(fresh.user.id,1);
  assert.equal(matchesAccount(a.token,fresh.token),false);
  assert.equal(matchesAccount(b.token,(await login(users[1],"original2")).token),true);
  assert.ok((await login(users[1],"updated-password")).error);
});
