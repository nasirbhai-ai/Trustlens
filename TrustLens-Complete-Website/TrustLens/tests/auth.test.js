const assert=require("node:assert/strict");
class Storage{constructor(){this.data=new Map()}getItem(k){return this.data.get(k)??null}setItem(k,v){this.data.set(k,String(v))}removeItem(k){this.data.delete(k)}}
Object.defineProperty(globalThis,"localStorage",{value:new Storage(),configurable:true});
Object.defineProperty(globalThis,"sessionStorage",{value:new Storage(),configurable:true});
Object.defineProperty(globalThis,"crypto",{value:require("node:crypto").webcrypto,configurable:true});
const modulePath=require.resolve("../dist/auth.js");
let auth=require(modulePath);
function reopen(){delete require.cache[modulePath];return require(modulePath);}
(async()=>{
  assert.equal(auth.getSession(),null);assert.equal(auth.consumeHandoff(),null);
  // Legacy guest sessions cannot bypass the new login requirement.
  sessionStorage.setItem("trustlens.demo.session.v1",JSON.stringify({id:"demo"}));
  assert.equal(auth.consumeHandoff(),null);
  assert.equal(sessionStorage.getItem("trustlens.demo.session.v1"),null);
  await assert.rejects(auth.register("Test","bad-email","Demo-pass"),/valid sample email/);
  await assert.rejects(auth.register("Test","demo@example.com","short"),/8–128/);
  const account=await auth.register("Demo User","demo@example.com","Demo-pass-123");
  assert.equal(auth.getSession(),null);assert.equal(auth.consumeHandoff(),null);
  const saved=localStorage.getItem("trustlens.demo.accounts.v1");
  assert.ok(!saved.includes("Demo-pass-123"));assert.equal(JSON.parse(saved)[0].hash.length,64);
  await assert.rejects(auth.register("Other","demo@example.com","Demo-pass-456"),/already uses/);
  await assert.rejects(auth.register("DEMO USER","other@example.com","Demo-pass-456"),/username is already taken/);
  await assert.rejects(auth.login("wrong","Demo-pass-123"),/incorrect/);
  await assert.rejects(auth.login("Demo User","wrong-password"),/incorrect/);
  assert.equal(auth.consumeHandoff(),null);
  const login=await auth.login("demo user","Demo-pass-123");assert.equal(login.id,account.id);
  assert.equal(auth.getSession(),null);
  // A single full document load can consume the successful login.
  auth=reopen();assert.equal(auth.consumeHandoff().id,account.id);assert.equal(auth.getSession().id,account.id);
  assert.equal(auth.historyKey(auth.getSession()),"trustlens.scans.v1."+account.id);
  // A refresh or reopen does not retain the authenticated profile.
  auth=reopen();assert.equal(auth.consumeHandoff(),null);assert.equal(auth.getSession(),null);
  await auth.login("Demo User","Demo-pass-123");auth=reopen();assert.equal(auth.consumeHandoff().id,account.id);
  auth.logout();assert.equal(auth.getSession(),null);assert.equal(auth.consumeHandoff(),null);
  await auth.login("Demo User","Demo-pass-123");auth.logout();auth=reopen();assert.equal(auth.consumeHandoff(),null);
  sessionStorage.setItem("trustlens.demo.handoff.v2",JSON.stringify({id:account.id,issuedAt:Date.now()-60000}));
  assert.equal(auth.consumeHandoff(),null);
  console.log("Username/password sign-in, unique usernames, registration, one-time handoff, refresh, reopening and logout tests passed");
})().catch(err=>{console.error(err);process.exitCode=1;});
