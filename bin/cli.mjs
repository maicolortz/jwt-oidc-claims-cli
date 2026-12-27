#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { DEMO_TOKEN, formatJwtReport, inspectJwtToken } from "../src/index.mjs";

const args = process.argv.slice(2);

function printHelp() {
  console.log(`jwt-oidc-claims-cli — Offline JWT / OIDC claims decoder & security hygiene auditor

Usage:
  node bin/cli.mjs --demo
  node bin/cli.mjs --demo --json
  node bin/cli.mjs --in examples/sample-tokens.json

Options:
  --demo                 Inspect bundled synthetic unsigned JWT sample
  --token <jwt>          Inspect a raw JWT string passed inline
  --in <file>            Path to text file or JSON object containing { "token": "..." }
  --now <epochSec>       Reference UNIX epoch timestamp for exp/nbf checks
  --max-ttl <sec>        Maximum allowed TTL in seconds (default 86400)
  --json                 Emit structured JSON output
  --help                 Show this help text
`);
}

function readVal(flag) {
  const idx = args.indexOf(flag);
  if (idx === -1 || idx + 1 >= args.length) return undefined;
  return args[idx + 1];
}

if (args.includes("--help") || args.includes("-h")) {
  printHelp();
  process.exit(0);
}

let token;
if (args.includes("--demo")) {
  token = DEMO_TOKEN;
} else if (readVal("--token")) {
  token = readVal("--token");
} else {
  const inFile = readVal("--in");
  if (!inFile) {
    printHelp();
    process.exit(1);
  }
  const raw = fs.readFileSync(path.resolve(process.cwd(), inFile), "utf8").trim();
  token = inFile.endsWith(".json") ? JSON.parse(raw).token : raw;
}

const nowEpoch = readVal("--now") !== undefined ? Number(readVal("--now")) : undefined;
const maxTtlSec = readVal("--max-ttl") !== undefined ? Number(readVal("--max-ttl")) : undefined;
const result = inspectJwtToken(token, { nowEpoch, maxTtlSec });

if (args.includes("--json")) {
  console.log(JSON.stringify(result, null, 2));
} else {
  console.log(formatJwtReport(result));
}
