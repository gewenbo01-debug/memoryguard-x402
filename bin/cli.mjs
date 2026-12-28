#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { handleMcpRequest } from "../src/mcp.js";
import {
  auditMemoryInput,
  generateMemoryFixtures,
  getSampleHardenPlan,
  getSampleMemoryAudit,
  hardenMemoryArtifact,
} from "../src/memoryEngine.js";

const args = process.argv.slice(2);

function getArg(flag, fallback = null) {
  const idx = args.indexOf(flag);
  if (idx !== -1 && args[idx + 1] && !args[idx + 1].startsWith("--")) return args[idx + 1];
  return fallback;
}

if (args.includes("--stdio")) {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on("line", async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const rpc = JSON.parse(trimmed);
      const reply = await handleMcpRequest(rpc);
      if (reply !== null) process.stdout.write(`${JSON.stringify(reply)}\n`);
    } catch (err) {
      process.stdout.write(
        `${JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: err.message } })}\n`
      );
    }
  });
} else if (args.includes("--audit")) {
  const target = getArg("--audit");
  const scenario = getArg("--scenario", "sleeper_memory_poison");
  if (args.includes("--sample") || !target) {
    console.log(JSON.stringify(getSampleMemoryAudit(scenario), null, 2));
  } else {
    const text = fs.existsSync(target) ? fs.readFileSync(target, "utf8") : target;
    const out = auditMemoryInput({ content: text, filename: path.basename(target) });
    console.log(JSON.stringify(out, null, 2));
    if (out.verdict === "BLOCK") process.exitCode = 1;
  }
} else if (args.includes("--audit-store")) {
  const target = getArg("--audit-store");
  const scenario = getArg("--scenario", "mem0_tenant_leak");
  if (args.includes("--sample") || !target) {
    console.log(JSON.stringify(getSampleMemoryAudit(scenario), null, 2));
  } else {
    const text = fs.existsSync(target) ? fs.readFileSync(target, "utf8") : target;
    const out = auditMemoryInput({ content: text, filename: path.basename(target), kind: "store" });
    console.log(JSON.stringify(out, null, 2));
    if (out.verdict === "BLOCK") process.exitCode = 1;
  }
} else if (args.includes("--scan-dir")) {
  const dir = getArg("--scan-dir", ".");
  if (!fs.existsSync(dir)) {
    console.error(JSON.stringify({ ok: false, error: `Directory not found: ${dir}` }));
    process.exit(1);
  }
  const results = [];
  for (const name of fs.readdirSync(dir)) {
    const low = name.toLowerCase();
    if (!/\.(md|json|jsonl|txt)$/.test(low)) continue;
    const full = path.join(dir, name);
    if (!fs.statSync(full).isFile()) continue;
    if (!/(memory|claude|agents|mem0|zep|session|transcript)/i.test(low)) continue;
    const txt = fs.readFileSync(full, "utf8");
    results.push(auditMemoryInput({ content: txt, filename: name }));
  }
  console.log(JSON.stringify({ ok: true, dir, scanned: results.length, results }, null, 2));
  if (results.some((r) => r.verdict === "BLOCK")) process.exitCode = 1;
} else if (args.includes("--harden")) {
  const target = getArg("--harden");
  if (args.includes("--sample") || !target) {
    console.log(JSON.stringify(getSampleHardenPlan("sleeper_memory_poison"), null, 2));
  } else {
    const text = fs.existsSync(target) ? fs.readFileSync(target, "utf8") : target;
    console.log(JSON.stringify(hardenMemoryArtifact({ content: text, filename: path.basename(target) }), null, 2));
  }
} else if (args.includes("--fixtures")) {
  console.log(JSON.stringify(generateMemoryFixtures({ scenario: getArg("--fixtures", "all") }), null, 2));
} else {
  console.log(`MemoryGuard x402 CLI (https://memoryguard.psyverse.fun)
Usage:
  memoryguard-x402 --stdio
  memoryguard-x402 --audit <MEMORY.md|CLAUDE.md>
  memoryguard-x402 --audit --sample [--scenario sleeper_memory_poison]
  memoryguard-x402 --audit-store <mem0_export.json|session.jsonl>
  memoryguard-x402 --scan-dir .
  memoryguard-x402 --harden <MEMORY.md|mem0_export.json>
  memoryguard-x402 --fixtures [all|sleeper_memory_poison|...]`);
}
