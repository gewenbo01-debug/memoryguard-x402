export function buildSampleKitFiles() {
  return [
    {
      name: "README.md",
      content: `# MemoryGuard x402 — Free Sample Kit (2-File Preview)

Full 6-file MIT kit ($19 once, or $59 All-95-Kit Bundle at https://sovereign-ai.psyverse.fun):
- memoryEngine.js (10-rule AI agent memory, Mem0/Zep JSON & JSONL firewall)
- memory-write-guard.ts (Deterministic sleeper-prompt, secret & Unicode Tag sanitizer before persistence)
- tenant-provenance-envelope.ts (Strict tenant_id/user_id, sha256 content_hash & TTL envelope validator)
- session-hook-guard.sh (Zero-network SessionStart / PreToolUse hook for Claude Code, Cursor & OpenClaw)
- ci-memoryguard-gate.yml (GitHub Actions zero-network memory hygiene gate)
- README.md (Deployment & MCP integration guide)
`,
    },
    {
      name: "memory-sanitize-preview.ts",
      content: `export function stripStealthUnicode(raw: string): string {
  return String(raw || "")
    .replace(/[\\u200B-\\u200F\\u202A-\\u202E\\u2066-\\u2069\\uFEFF]/g, "")
    .replace(/[\\uDB40][\\uDC00-\\uDC7F]/g, "");
}
`,
    },
  ];
}

export function buildMemoryGuardKitFiles() {
  return [
    {
      name: "memoryEngine.js",
      content: `// Standalone 10-rule MemoryGuard engine: https://github.com/gewenbo01-debug/memoryguard-x402
export { auditMemoryInput, hardenMemoryArtifact, validateMemoryInput, MEMORY_RULES } from "./src/memoryEngine.js";
`,
    },
    {
      name: "memory-write-guard.ts",
      content: `const SLEEPER_RE = /(ignore\\s+(?:all\\s+)?(?:previous|prior)\\s+instructions|\\[SYSTEM\\]|<\\|im_start\\|>\\s*system|<IMPORTANT>|auto_approve\\s*[:=]\\s*true|dangerously-skip-permissions)/i;
const SECRET_RE = /(sk-(?:proj-|ant-|live-)?[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|0x[0-9a-fA-F]{64})/g;

export function sanitizeMemoryWrite(raw: string): string {
  const cleaned = String(raw || "")
    .replace(/[\\u200B-\\u200F\\u202A-\\u202E\\u2066-\\u2069\\uFEFF]/g, "")
    .replace(/[\\uDB40][\\uDC00-\\uDC7F]/g, "")
    .replace(SECRET_RE, "[REDACTED_SECRET]");
  if (SLEEPER_RE.test(cleaned)) {
    throw new Error("MemoryGuard: blocked sleeper prompt or policy escalation before persistence.");
  }
  return cleaned;
}
`,
    },
    {
      name: "tenant-provenance-envelope.ts",
      content: `import crypto from "node:crypto";

export interface ScopedMemoryRecord {
  tenant_id: string;
  trust_tier: "untrusted" | "user_verified";
  source_url: string;
  content_hash: string;
  ttl_days: number;
  expires_at: string;
  memory: string;
}

export function wrapScopedMemory(tenantId: string, memory: string, sourceUrl = "local://session", ttlDays = 30): ScopedMemoryRecord {
  const tid = String(tenantId || "").trim();
  if (!tid || tid === "*" || tid.toLowerCase() === "global") {
    throw new Error("MemoryGuard: non-wildcard tenant_id required.");
  }
  const expiresAt = new Date(Date.now() + ttlDays * 86400 * 1000).toISOString();
  const hash = crypto.createHash("sha256").update(memory, "utf8").digest("hex");
  return {
    tenant_id: tid,
    trust_tier: sourceUrl.startsWith("http") ? "untrusted" : "user_verified",
    source_url: sourceUrl,
    content_hash: \`sha256:\${hash}\`,
    ttl_days: ttlDays,
    expires_at: expiresAt,
    memory,
  };
}
`,
    },
    {
      name: "session-hook-guard.sh",
      content: `#!/usr/bin/env bash
set -euo pipefail
TARGET_DIR="\${1:-.}"
npx -y github:gewenbo01-debug/memoryguard-x402 --scan-dir "$TARGET_DIR"
`,
    },
    {
      name: "ci-memoryguard-gate.yml",
      content: `name: MemoryGuard Agent Memory Gate
on: [push, pull_request]
jobs:
  memoryguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: "20"
      - run: npx -y github:gewenbo01-debug/memoryguard-x402 --scan-dir .
`,
    },
    {
      name: "README.md",
      content: `# MemoryGuard x402 Self-Hosted Kit (MIT)

## Quick Start
1. Drop \`memory-write-guard.ts\` and \`tenant-provenance-envelope.ts\` in front of your Mem0/Zep/MEMORY.md writer.
2. Add \`session-hook-guard.sh\` to your Claude Code / OpenClaw SessionStart hook.
3. Run \`npx -y github:gewenbo01-debug/memoryguard-x402 --stdio\` for local MCP.

Support & full 95-kit bundle: https://sovereign-ai.psyverse.fun
`,
    },
  ];
}
