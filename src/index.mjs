const PII_CLAIM_KEYS = new Set(["ssn", "password", "passwd", "credit_card", "card_number", "tax_id", "secret"]);
const DEMO_NOW_EPOCH = 1798358400; // 2026-12-27T08:00:00Z

export function encodeSyntheticJwt(header, payload, signature = "demo_sig") {
  const b64u = (obj) => Buffer.from(JSON.stringify(obj), "utf8").toString("base64url");
  return `${b64u(header)}.${b64u(payload)}.${signature}`;
}

export const DEMO_TOKEN = encodeSyntheticJwt(
  { alg: "none", typ: "JWT" },
  {
    sub: "user_demo_402",
    iss: "https://issuer.example.invalid",
    iat: DEMO_NOW_EPOCH - 172800,
    exp: DEMO_NOW_EPOCH - 3600,
    email: "demo.member@example.invalid",
    email_verified: false,
    ssn: "000-00-0000",
  },
  "unsigned_demo"
);

function decodeBase64UrlJson(part, label) {
  try {
    const raw = Buffer.from(part, "base64url").toString("utf8");
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error(`${label} is not a JSON object`);
    }
    return parsed;
  } catch (err) {
    throw new Error(`Invalid JWT ${label}: ${err.message}`);
  }
}

export function inspectJwtToken(token, options = {}) {
  const nowEpoch = options.nowEpoch ?? DEMO_NOW_EPOCH;
  const maxTtlSec = options.maxTtlSec ?? 86400;
  const parts = String(token || "").trim().split(".");
  if (parts.length !== 3) {
    throw new Error("Malformed JWT: expected 3 dot-separated segments");
  }

  const header = decodeBase64UrlJson(parts[0], "header");
  const payload = decodeBase64UrlJson(parts[1], "payload");
  const sigPresent = parts[2].length > 0;
  const findings = [];

  const alg = String(header.alg || "");
  if (!alg || alg.toLowerCase() === "none") {
    findings.push({ severity: "critical", rule: "JWT_ALG_NONE", detail: `Unsafe algorithm header: '${alg || "missing"}'` });
  } else if (alg.startsWith("HS") && !header.kid) {
    findings.push({ severity: "medium", rule: "JWT_SYMMETRIC_NO_KID", detail: `Symmetric algorithm ${alg} without key identifier (kid)` });
  }

  for (const claim of ["iss", "aud", "sub", "exp", "iat"]) {
    if (payload[claim] === undefined || payload[claim] === null || payload[claim] === "") {
      findings.push({
        severity: claim === "exp" || claim === "iss" || claim === "aud" ? "high" : "medium",
        rule: `JWT_MISSING_${claim.toUpperCase()}`,
        detail: `Required claim '${claim}' is missing`,
      });
    }
  }

  let ttlSec = null;
  let expired = false;
  if (typeof payload.exp === "number") {
    expired = payload.exp <= nowEpoch;
    if (expired) {
      findings.push({ severity: "high", rule: "JWT_EXPIRED", detail: `Token expired ${nowEpoch - payload.exp}s before reference time` });
    }
    if (typeof payload.iat === "number") {
      ttlSec = payload.exp - payload.iat;
      if (ttlSec > maxTtlSec) {
        findings.push({ severity: "medium", rule: "JWT_EXCESSIVE_TTL", detail: `Token TTL (${ttlSec}s) exceeds ${maxTtlSec}s policy` });
      }
    }
  }

  if (typeof payload.nbf === "number" && payload.nbf > nowEpoch) {
    findings.push({ severity: "medium", rule: "JWT_NOT_YET_VALID", detail: `nbf is ${payload.nbf - nowEpoch}s in the future` });
  }

  if (payload.email_verified === false) {
    findings.push({ severity: "medium", rule: "OIDC_EMAIL_UNVERIFIED", detail: "OIDC email_verified claim is false" });
  }

  const piiKeysFound = Object.keys(payload).filter((k) => PII_CLAIM_KEYS.has(k.toLowerCase()));
  if (piiKeysFound.length > 0) {
    findings.push({
      severity: "critical",
      rule: "JWT_EMBEDDED_PII",
      detail: `Sensitive claim key(s) present in base64url-readable payload: ${piiKeysFound.join(", ")}`,
    });
  }

  const maskedPayload = Object.fromEntries(
    Object.entries(payload).map(([k, v]) => [k, PII_CLAIM_KEYS.has(k.toLowerCase()) ? "[REDACTED:PII]" : v])
  );

  const verdict = findings.some((f) => f.severity === "critical")
    ? "CRITICAL"
    : findings.length > 0
      ? "WARN"
      : "PASS";

  return {
    signatureVerification: "NOT_PERFORMED_OFFLINE_DECODE_ONLY",
    verdict,
    alg: alg || "missing",
    signaturePresent: sigPresent,
    signatureMasked: sigPresent ? `${parts[2].slice(0, 4)}... (len=${parts[2].length})` : "absent",
    expired,
    ttlSec,
    header,
    payload: maskedPayload,
    findingsCount: findings.length,
    findings,
  };
}

export function formatJwtReport(res) {
  return [
    `JWT / OIDC Claims Inspection (${res.verdict})`,
    "==========================================",
    `Signature check  : ${res.signatureVerification}`,
    `Algorithm        : ${res.alg}`,
    `Signature        : ${res.signatureMasked}`,
    `Expired / TTL    : ${res.expired ? "EXPIRED" : "ACTIVE"} / ${res.ttlSec ?? "n/a"}s`,
    `Findings         : ${res.findingsCount}`,
    "",
    ...res.findings.map((f) => `  [${f.severity.toUpperCase()}] ${f.rule}: ${f.detail}`),
  ].join("\n");
}
