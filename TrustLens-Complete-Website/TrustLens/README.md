# TrustLens — AI-Powered Digital Fraud Detection

A responsive, browser-local educational prototype. It checks website addresses, suspicious messages, email text and payment requests using a simple Naive Bayes classifier trained from illustrative examples and weighted rules. It does not connect to live fraud intelligence or open URLs. Risk scores are ordinal estimates, not probabilities or guarantees.

## Run locally
Open a terminal in this folder and run (or use VS Code Live Server):

```
python -m http.server 8000 --directory dist
```

Then open http://localhost:8000 in a browser. No API key or external dependency is required. The homepage redirects to the login screen. Create a local demo account with a username, sample email and a unique password not used elsewhere, then sign in using only your username and password. Email is required only when creating an account. New usernames must be unique (case-insensitive). Each new dashboard document (including refresh or reopening the website) requires another explicit sign-in. The sign-in handoff is consumed once; navigation between sections in the dashboard does not require re-authentication. The account form uses Web Crypto PBKDF2 and requires HTTPS or localhost. Sign out using the sidebar icon. Account records and history are local to the browser, and the active dashboard session lives only in memory; this is a UI demonstration, not real server-side authentication or a secure access boundary.

## Architecture
- `dist/login.html`, `dist/login.css`, `dist/login.js`: custom login and signup experience
- `dist/auth.js`: local demonstration account and session handling
- `dist/index.html`: responsive views and scan form
- `dist/style.css`: custom UI
- `dist/engine.js`: local Naive Bayes model and deterministic pattern rules
- `dist/app.js`: navigation, risk display, redacted local scan records, report/CSV exports
- `tests/engine.test.js`: repeatable model and URL validation tests

Original scan text, URLs and sensitive credentials submitted for scanning are not saved; only type, structural preview, score and generic detected patterns are stored locally. Local demo accounts store the sample email, display name, salt and password hash (not the password itself). Do not paste sensitive credentials or private information into the form.

## Test
Run `node tests/engine.test.js` and `node tests/auth.test.js`.

This is a college demonstration, not a production fraud prevention service. It is not a server-backed full-stack implementation or native mobile app. The training corpus is synthetic and has not been independently validated.
