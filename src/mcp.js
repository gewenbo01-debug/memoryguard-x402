import { CANONICAL_URL, PRICING, SERVICE_ID, SERVICE_NAME, SERVICE_VERSION } from "./config.js";
import {
  auditLiveMemoryUrl,
  auditMemoryInput,
  getSampleHardenPlan,
  getSampleMemoryAudit,
  hardenMemoryArtifact,
  validateMemoryInput,
} from "./memoryEngine.js";
import { buildPaymentRequiredBody, extractPaymentHeader, verifyAndSettleX402 } from "./x402.js";

const TOOL_LIST = [
  {
    name: "audit_memory_file",
    description:
      "Deterministic AI agent MEMORY.md, CLAUDE.md & AGENTS.md firewall: catches sleeper prompt smuggling, Plane-14 Unicode tags, plaintext API/private keys, exfil beacons & auto_approve escalation.",
    annotations: {
      title: "Agent Memory File Firewall",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        content: { type: "string", maxLength: 524288, description: "Raw MEMORY.md, CLAUDE.md, or agent memory markdown text" },
        filename: { type: "string", description: "Filename (e.g. MEMORY.md, CLAUDE.md)" },
        sample: { type: "boolean", description: "Return calibrated poisoned MEMORY.md sleeper prompt sample audit" },
      },
    },
  },
  {
    name: "audit_memory_store",
    description:
      "Scan Mem0/Zep/LangMem JSON memory stores, session JSONL transcripts, or a public https:// memory export for cross-tenant wildcard '*' leaks, missing provenance/TTL, secrets & PII.",
    annotations: {
      title: "Mem0/Zep & JSONL Store Auditor",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        content: { type: "string", maxLength: 524288, description: "Raw Mem0 JSON, Zep export, or session JSONL text" },
        url: { type: "string", format: "uri", description: "Optional public https:// URL to fetch safely and audit" },
        filename: { type: "string", description: "Filename (e.g. mem0_export.json, session.jsonl)" },
        sample: { type: "boolean", description: "Return calibrated Mem0 cross-tenant leak sample audit" },
      },
    },
  },
  {
    name: "harden_memory_store",
    description:
      "Audit MEMORY.md, Mem0 JSON, or session JSONL and emit a hardened artifact stripping sleeper prompts, Unicode tags, plaintext keys & escalation flags while injecting tenant/provenance/TTL metadata.",
    annotations: {
      title: "Agent Memory Auto-Hardener",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        content: { type: "string", maxLength: 524288, description: "Raw MEMORY.md, Mem0 JSON, or JSONL transcript" },
        filename: { type: "string", description: "Filename (default MEMORY.md)" },
        sample: { type: "boolean", description: "Return calibrated memory auto-hardening plan sample" },
      },
    },
  },
  {
    name: "get_memoryguard_health",
    description: "Check MemoryGuard x402 service health, Base USDC treasury address, and deterministic rule engine status.",
    annotations: {
      title: "MemoryGuard Service Health",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {},
    },
  },
];

export const MCP_TOOLS = TOOL_LIST;

function jsonRpcResult(id, result) {
  return { jsonrpc: "2.0", id: id ?? null, result };
}

function jsonRpcError(id, code, message) {
  return { jsonrpc: "2.0", id: id ?? null, error: { code, message } };
}

async function runWithOptionalX402({ headers, baseUrl, pathname, amountAtomic, description, runner }) {
  const paymentPayload = extractPaymentHeader(headers);
  if (paymentPayload) {
    const resourceUrl = `${baseUrl}${pathname}`;
    const settled = await verifyAndSettleX402({ paymentPayload, amountAtomic, resourceUrl, description });
    if (!settled.ok) {
      return {
        isError: true,
        content: [{ type: "text", text: JSON.stringify(buildPaymentRequiredBody({ amountAtomic, resourceUrl, description })) }],
      };
    }
  }
  const out = await runner();
  return { content: [{ type: "text", text: JSON.stringify(out, null, 2) }] };
}

export async function handleMcpRequest(rpc, { baseUrl = CANONICAL_URL, headers = {} } = {}) {
  if (!rpc || typeof rpc !== "object") return jsonRpcError(null, -32600, "Invalid JSON-RPC request");
  const { id, method, params } = rpc;

  if (method === "notifications/initialized" || method === "notifications/cancelled") {
    return null;
  }

  if (method === "initialize") {
    return jsonRpcResult(id, {
      protocolVersion: "2024-11-05",
      capabilities: { tools: {} },
      serverInfo: { name: SERVICE_ID, title: SERVICE_NAME, version: SERVICE_VERSION },
    });
  }

  if (method === "ping") {
    return jsonRpcResult(id, {});
  }

  if (method === "tools/list") {
    return jsonRpcResult(id, { tools: TOOL_LIST });
  }

  if (method === "tools/call") {
    const name = params?.name;
    const args = params?.arguments || {};

    if (name === "get_memoryguard_health") {
      return jsonRpcResult(id, {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                ok: true,
                service: SERVICE_ID,
                version: SERVICE_VERSION,
                canonicalUrl: CANONICAL_URL,
                tools: TOOL_LIST.length,
                rules: 10,
                pricingUsd: { auditFile: 0.002, auditStore: 0.002, harden: 0.003, fixtures: 0.002 },
              },
              null,
              2
            ),
          },
        ],
      });
    }

    if (name === "audit_memory_file") {
      if (!args.sample && !args.content) {
        return jsonRpcResult(id, {
          isError: true,
          content: [{ type: "text", text: "Provide content or set sample=true." }],
        });
      }
      const validationErr = args.content ? validateMemoryInput({ content: args.content }) : null;
      if (validationErr) return jsonRpcResult(id, { isError: true, content: [{ type: "text", text: validationErr }] });
      const res = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/memory/audit-file",
        amountAtomic: PRICING.auditFileAtomic,
        description: "AI Agent MEMORY.md & CLAUDE.md security audit",
        runner: async () =>
          args.sample
            ? getSampleMemoryAudit("sleeper_memory_poison")
            : auditMemoryInput({ content: args.content, filename: args.filename || "MEMORY.md", kind: "file" }),
      });
      return jsonRpcResult(id, res);
    }

    if (name === "audit_memory_store") {
      if (!args.sample && !args.content && !args.url) {
        return jsonRpcResult(id, {
          isError: true,
          content: [{ type: "text", text: "Provide content, url, or set sample=true." }],
        });
      }
      const validationErr = validateMemoryInput({
        ...(args.content !== undefined ? { content: args.content } : {}),
        ...(args.url !== undefined ? { url: args.url } : {}),
      });
      if (validationErr) return jsonRpcResult(id, { isError: true, content: [{ type: "text", text: validationErr }] });
      const res = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/memory/audit-store",
        amountAtomic: PRICING.auditStoreAtomic,
        description: "Mem0/Zep JSON & JSONL memory store isolation audit",
        runner: async () => {
          if (args.url) return auditLiveMemoryUrl(args.url);
          if (args.sample) return getSampleMemoryAudit("mem0_tenant_leak");
          return auditMemoryInput({ content: args.content, filename: args.filename || "mem0_export.json", kind: "store" });
        },
      });
      return jsonRpcResult(id, res);
    }

    if (name === "harden_memory_store") {
      if (!args.sample && !args.content) {
        return jsonRpcResult(id, {
          isError: true,
          content: [{ type: "text", text: "Provide content or set sample=true." }],
        });
      }
      const validationErr = args.content ? validateMemoryInput({ content: args.content }) : null;
      if (validationErr) return jsonRpcResult(id, { isError: true, content: [{ type: "text", text: validationErr }] });
      const res = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/memory/harden",
        amountAtomic: PRICING.hardenAtomic,
        description: "Deterministic AI Agent Memory auto-hardening plan",
        runner: async () =>
          args.sample
            ? getSampleHardenPlan("sleeper_memory_poison")
            : hardenMemoryArtifact({ content: args.content, filename: args.filename || "MEMORY.md" }),
      });
      return jsonRpcResult(id, res);
    }

    return jsonRpcError(id, -32601, `Unknown tool: ${name}`);
  }

  return jsonRpcError(id, -32601, `Method not found: ${method}`);
}
