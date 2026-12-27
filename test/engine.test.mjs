import test from "node:test";
import assert from "node:assert/strict";
import { DEMO_TOKEN, encodeSyntheticJwt, inspectJwtToken } from "../src/index.mjs";

const NOW = 1798358400;

test("flags alg none as critical security risk", () => {
  const res = inspectJwtToken(DEMO_TOKEN, { nowEpoch: NOW });
  assert.equal(res.alg, "none");
  assert.ok(res.findings.some((f) => f.rule === "JWT_ALG_NONE"));
  assert.equal(res.verdict, "CRITICAL");
});

test("flags expired tokens, excessive TTL, and missing aud claim", () => {
  const res = inspectJwtToken(DEMO_TOKEN, { nowEpoch: NOW });
  const rules = new Set(res.findings.map((f) => f.rule));
  assert.equal(res.expired, true);
  assert.ok(rules.has("JWT_EXPIRED"));
  assert.ok(rules.has("JWT_EXCESSIVE_TTL"));
  assert.ok(rules.has("JWT_MISSING_AUD"));
});

test("flags embedded PII keys and masks them in decoded output", () => {
  const res = inspectJwtToken(DEMO_TOKEN, { nowEpoch: NOW });
  assert.ok(res.findings.some((f) => f.rule === "JWT_EMBEDDED_PII"));
  assert.equal(res.payload.ssn, "[REDACTED:PII]");
  assert.equal(res.signatureVerification, "NOT_PERFORMED_OFFLINE_DECODE_ONLY");
});

test("passes a healthy RS256 OIDC token with short TTL and required claims", () => {
  const clean = encodeSyntheticJwt(
    { alg: "RS256", kid: "k1", typ: "JWT" },
    { sub: "u_99", iss: "https://idp.example.invalid", aud: "web-app", iat: NOW - 600, exp: NOW + 1800, email_verified: true },
    "demo_rs_sig"
  );
  const res = inspectJwtToken(clean, { nowEpoch: NOW });
  assert.equal(res.verdict, "PASS");
  assert.equal(res.findingsCount, 0);
  assert.equal(res.ttlSec, 2400);
});

test("throws descriptive error on malformed JWT string", () => {
  assert.throws(() => inspectJwtToken("not-a-jwt"), /Malformed JWT/);
});
