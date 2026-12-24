const assert=require("node:assert/strict");
const e=require("../dist/engine.js");
for(const [text,type] of [
 ["http://secure-bank-verify-login.example/verify-account","url"],
 ["URGENT: Your bank account will be blocked today. Update your KYC immediately and share your OTP.","message"],
 ["Subject: Immediate action required. Account suspended. Confirm your password and billing information at http://verify-account-login.example/login","email"],
 ["To receive your refund, scan this QR code and enter your UPI PIN immediately. Pay a processing fee to release funds.","payment"]
]){const r=e.analyze(text,type);console.log(type,r.score,r.risk);assert.ok(r.score>=35);assert.ok(r.signals.length);}
for(const [text,type] of [["https://example.com","url"],["Please bring your laptop to our college meeting tomorrow","message"],["Order delivered successfully","email"],["Payment received, thank you for shopping","payment"]]){const r=e.analyze(text,type);console.log(type,r.score,r.risk);assert.equal(r.risk,"low");}
assert.throws(()=>e.analyze("javascript:alert(1)","url"));
assert.throws(()=>e.analyze("not a url","url"));
assert.throws(()=>e.analyze("","message"));
assert.throws(()=>e.analyze("x".repeat(10001),"message"));
assert.ok(!e.redact("Password abc123","message").includes("abc123"));
assert.ok(!e.redact("https://user:password@example.com/secret","url").includes("password"));
assert.ok(!e.redact("https://user:password@example.com/secret","url").includes("example.com"));
console.log("All tests passed");
