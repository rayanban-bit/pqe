// Run with: node --test test/
const test = require("node:test");
const assert = require("node:assert");
const pqe = require("../docs/pqe.js");

const blocks = (r) => r.findings.filter((f) => f.level === "block");

test("nginx: missing PQ group and TLS 1.2 only are both blocked and fixed", () => {
  const cfg = "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.2;\n  ssl_ecdh_curve X25519:prime256v1;\n}\n";
  const r = pqe.checkConfig(cfg);
  assert.strictEqual(r.stack, "nginx");
  assert.strictEqual(blocks(r).length, 2);
  assert.match(r.fixed, /ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;/);
  assert.match(r.fixed, /ssl_protocols TLSv1\.2 TLSv1\.3;/);
  // fixed config passes
  assert.strictEqual(blocks(pqe.checkConfig(r.fixed, "nginx")).length, 0);
});

test("nginx: default config is fine", () => {
  const r = pqe.checkConfig("server {\n listen 443 ssl;\n ssl_certificate a.crt;\n}\n");
  assert.strictEqual(blocks(r).length, 0);
  assert.strictEqual(r.changed, false);
});

test("old OpenSSL is a blocker, 3.5 is fine", () => {
  assert.strictEqual(blocks(pqe.checkConfig("built with OpenSSL 3.0.13", "nginx")).length, 1);
  assert.strictEqual(blocks(pqe.checkConfig("OpenSSL 3.5.1 1 Jul 2025", "nginx")).length, 0);
  assert.strictEqual(blocks(pqe.checkConfig("OpenSSL 1.1.1w")).length, 1);
});

test("apache: group override and protocol", () => {
  const cfg = "<VirtualHost *:443>\n  SSLEngine on\n  SSLProtocol -all +TLSv1.2\n  SSLOpenSSLConfCmd Curves X25519:secp256r1\n</VirtualHost>\n";
  const r = pqe.checkConfig(cfg);
  assert.strictEqual(r.stack, "apache");
  assert.strictEqual(blocks(r).length, 2);
  assert.strictEqual(blocks(pqe.checkConfig(r.fixed, "apache")).length, 0);
});

test("haproxy: curves and max version", () => {
  const cfg = "global\n  ssl-default-bind-curves X25519:P-256\n  ssl-default-bind-options ssl-max-ver TLSv1.2\nfrontend web\n  bind :443 ssl crt /etc/site.pem\n";
  const r = pqe.checkConfig(cfg);
  assert.strictEqual(r.stack, "haproxy");
  assert.strictEqual(blocks(r).length, 2);
  assert.strictEqual(blocks(pqe.checkConfig(r.fixed, "haproxy")).length, 0);
});

test("caddy: explicit curves list", () => {
  const cfg = "example.com {\n  tls {\n    curves x25519 secp256r1\n  }\n  reverse_proxy localhost:8080\n}\n";
  const r = pqe.checkConfig(cfg);
  assert.strictEqual(r.stack, "caddy");
  assert.strictEqual(blocks(r).length, 1);
  assert.match(r.fixed, /curves x25519mlkem768 x25519 secp256r1/);
});

test("go: CurvePreferences, MaxVersion and GODEBUG", () => {
  const src = 'cfg := &tls.Config{\n  CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},\n  MaxVersion: tls.VersionTLS12,\n}\n//go:debug tlsmlkem=0\n';
  const r = pqe.checkConfig(src);
  assert.strictEqual(r.stack, "go");
  assert.strictEqual(blocks(r).length, 3);
  assert.match(r.fixed, /tls\.X25519MLKEM768, tls\.X25519/);
});

test("node: ecdhCurve and maxVersion", () => {
  const src = "const https = require('https');\nhttps.createServer({ key, cert, ecdhCurve: 'prime256v1', maxVersion: 'TLSv1.2' }, app);\n";
  const r = pqe.checkConfig(src);
  assert.strictEqual(r.stack, "node");
  assert.strictEqual(blocks(r).length, 2);
  assert.strictEqual(blocks(pqe.checkConfig(r.fixed, "node")).length, 0);
});

test("traefik: curvePreferences", () => {
  const cfg = "tls:\n  options:\n    default:\n      curvePreferences:\n        - CurveP521\n        - CurveP384\n";
  const r = pqe.checkConfig(cfg, "traefik");
  assert.strictEqual(blocks(r).length, 1);
});

test("code scan: finds key exchange, signatures, JWT and libraries", () => {
  const src = [
    "const crypto = require('crypto');",
    "const { publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });",
    "const a = crypto.createECDH('prime256v1');",
    "jwt.sign(p, k, { algorithm: 'ES256' });",
    "crypto.publicEncrypt(publicKey, buf);",
    '"dependencies": { "node-rsa": "^1.1.1" }',
  ].join("\n");
  const r = pqe.scanCode(src);
  assert.strictEqual(r.summary.keyExchange, 2);
  assert.strictEqual(r.summary.signatures, 2);
  assert.strictEqual(r.summary.libraries, 1);
  assert.strictEqual(r.language, "js");
  assert.strictEqual(r.findings[0].level, "block");
});

test("code scan: already post-quantum lines are not flagged", () => {
  const r = pqe.scanCode("const k = ml_kem768.keygen(); // X25519MLKEM768 hybrid\n");
  assert.strictEqual(r.findings.length, 0);
});

test("code scan: Go and Python", () => {
  assert.ok(pqe.scanCode("package main\nk, _ := rsa.GenerateKey(rand.Reader, 2048)\n").summary.signatures === 1);
  assert.ok(pqe.scanCode("from cryptography.hazmat.primitives.asymmetric import ec\nk = ec.generate_private_key(ec.SECP256R1())\n").summary.signatures === 1);
});
