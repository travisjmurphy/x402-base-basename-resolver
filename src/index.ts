// x402-base-basename-resolver: live Base Mainnet Basenames (*.base.eth) forward & reverse resolution.
// Cloudflare Worker + MCP server. Pure Web Standards, zero runtime dependencies.

import {
  BASENAMES_REGISTRY,
  BASENAMES_REVERSE_REGISTRAR,
  BASE_USDC,
  CHAIN_ID,
  DEFAULT_BASE_RPC_FALLBACK_URL,
  DEFAULT_BASE_RPC_URL,
  InputError,
  NETWORK,
  RpcError,
  resolveBaseName,
  reverseResolveBaseAddress,
  type FetchLike,
} from "./basenames.ts";
import {
  CORS_HEADERS,
  DEFAULT_FACILITATOR_URL,
  buildPaymentRequirements,
  jsonResponse,
  validatePayTo,
  withX402Payment,
  type Env as BaseEnv,
  type PaymentDeps,
  type ResourceOutcome,
} from "./x402.ts";

export * from "./keccak.ts";
export * from "./basenames.ts";
export { CORS_HEADERS, DEFAULT_FACILITATOR_URL, validatePayTo } from "./x402.ts";

export interface Env extends BaseEnv {
  BASE_RPC_FALLBACK_URL?: string;
}

export const SERVICE_NAME = "x402-base-basename-resolver";
export const SERVICE_VERSION = "1.0.0";
export const SERVICE_DESCRIPTION =
  "Live Base Mainnet Basenames (*.base.eth) forward and reverse resolver: normalizes *.base.eth names fail-closed, computes pure-TypeScript Keccak-256 EIP-137 namehash, queries the official Base Mainnet Basenames Registry and L2 Reverse Registrar, reports EOA vs contract addressType, and runs forward-resolution verification to catch spoofed reverse records. Read-only RPC; never signs or sends transactions.";

export interface WorkerDeps extends PaymentDeps {
  fetchImpl?: FetchLike;
  rpcUrl?: string;
  fallbackUrl?: string;
}

export interface RouteDef {
  path: string;
  methods: string[];
  amount: string;
  priceUsd: string;
  tool: string;
  description: string;
  inputSchema: Record<string, unknown>;
}

const BASENAME_PROP = {
  type: "string",
  pattern: "^[a-zA-Z0-9-]+(\.[a-zA-Z0-9-]+)*\.base\.eth$",
  maxLength: 253,
  description: "Base Mainnet Basename (*.base.eth, e.g. jesse.base.eth)",
};

const ADDR_PROP = {
  type: "string",
  pattern: "^0x[0-9a-fA-F]{40}$",
  description: "Base Mainnet address (0x + 40 hex chars)",
};

export const PAID_ROUTES: RouteDef[] = [
  {
    path: "/v1/resolve-basename",
    methods: ["GET", "POST"],
    amount: "2000",
    priceUsd: "0.002",
    tool: "resolve_base_name",
    description:
      "Resolve a Base Mainnet *.base.eth name to its resolver, EIP-55 address, and addressType (eoa | contract) via EIP-137 namehash against the official Base Mainnet Basenames Registry.",
    inputSchema: { type: "object", properties: { name: BASENAME_PROP }, required: ["name"] },
  },
  {
    path: "/v1/reverse-basename",
    methods: ["GET", "POST"],
    amount: "2000",
    priceUsd: "0.002",
    tool: "reverse_resolve_base_address",
    description:
      "Reverse-resolve a Base Mainnet address to its primary *.base.eth name via the official Base Mainnet L2 Reverse Registrar and run forward-resolution verification (forwardVerified) to detect spoofed reverse records.",
    inputSchema: { type: "object", properties: { address: ADDR_PROP }, required: ["address"] },
  },
];

function rpcOptions(env: Env, deps: WorkerDeps) {
  return {
    rpcUrl: deps.rpcUrl || env.BASE_RPC_URL || DEFAULT_BASE_RPC_URL,
    fallbackUrl: deps.fallbackUrl ?? (env.BASE_RPC_FALLBACK_URL || DEFAULT_BASE_RPC_FALLBACK_URL),
    fetchImpl: deps.fetchImpl,
  };
}

async function readParams(request: Request): Promise<Record<string, unknown>> {
  const url = new URL(request.url);
  const out: Record<string, unknown> = {};
  url.searchParams.forEach((v, k) => { out[k] = v; });
  if (request.method === "POST") {
    const text = await request.text();
    if (text.trim()) {
      let body: unknown;
      try {
        body = JSON.parse(text);
      } catch {
        throw new InputError("INVALID_JSON", "body", "Request body must be valid JSON.");
      }
      if (!body || typeof body !== "object" || Array.isArray(body)) {
        throw new InputError("INVALID_JSON", "body", "Request body must be a JSON object.");
      }
      Object.assign(out, body as Record<string, unknown>);
    }
  }
  return out;
}

async function runRoute(route: RouteDef, params: Record<string, unknown>, env: Env, deps: WorkerDeps): Promise<unknown> {
  const opts = rpcOptions(env, deps);
  if (route.path === "/v1/resolve-basename") {
    return await resolveBaseName(params.name, opts);
  }
  if (route.path === "/v1/reverse-basename") {
    return await reverseResolveBaseAddress(params.address, opts);
  }
  throw new Error("Unknown route: " + route.path);
}

function errorOutcome(err: unknown): ResourceOutcome {
  if (err instanceof InputError) {
    return { response: jsonResponse({ error: err.code, field: err.field, message: err.message }, 400), skipSettle: true };
  }
  if (err instanceof RpcError) {
    return { response: jsonResponse({ error: err.code, message: err.message }, 502), skipSettle: true };
  }
  return {
    response: jsonResponse({ error: "INTERNAL_ERROR", message: err instanceof Error ? err.message : String(err) }, 500),
    skipSettle: true,
  };
}

function payToOrNull(env: Env): string | null {
  const c = validatePayTo(env.X402_PAY_TO);
  return c.ok ? c.payTo : null;
}

export function buildDiscovery(origin: string, env: Env): Record<string, unknown> {
  const payTo = payToOrNull(env);
  const facilitator = String(env.X402_FACILITATOR_URL || DEFAULT_FACILITATOR_URL);
  const resources: Record<string, unknown>[] = PAID_ROUTES.flatMap((r) =>
    r.methods.map((m) => ({
      resource: origin + r.path,
      method: m,
      path: r.path,
      description: r.description,
      mimeType: "application/json",
      priceUsd: r.priceUsd,
      inputSchema: r.inputSchema,
      accepts: [{ ...buildPaymentRequirements(payTo ?? "", r.amount), payTo }],
    }))
  );
  resources.push({
    resource: origin + "/mcp",
    method: "POST",
    path: "/mcp",
    description:
      "MCP JSON-RPC 2.0 tools/call (resolve_base_name $0.002, reverse_resolve_base_address $0.002). initialize, notifications/initialized, ping and tools/list are free.",
    mimeType: "application/json",
    priceUsd: "0.002",
    inputSchema: {
      type: "object",
      properties: { jsonrpc: { type: "string" }, id: {}, method: { type: "string" }, params: { type: "object" } },
      required: ["jsonrpc", "method"],
    },
    accepts: [{ ...buildPaymentRequirements(payTo ?? "", "2000"), payTo }],
  });
  return {
    x402Version: 2,
    service: SERVICE_NAME,
    name: SERVICE_NAME,
    version: SERVICE_VERSION,
    description: SERVICE_DESCRIPTION,
    network: NETWORK,
    chainId: CHAIN_ID,
    asset: BASE_USDC,
    usdc: BASE_USDC,
    payTo,
    configured: payTo !== null,
    facilitator,
    facilitatorUrl: facilitator,
    rpc: {
      chain: NETWORK,
      defaultUrl: DEFAULT_BASE_RPC_URL,
      fallbackUrl: DEFAULT_BASE_RPC_FALLBACK_URL,
      methods: ["eth_call", "eth_getCode"],
    },
    contracts: {
      registry: BASENAMES_REGISTRY,
      reverseRegistrar: BASENAMES_REVERSE_REGISTRAR,
      usdc: BASE_USDC,
    },
    resources,
    endpoints: [
      { method: "GET", path: "/health", price: "free" },
      { method: "GET", path: "/", price: "free" },
      { method: "GET", path: "/.well-known/x402.json", price: "free" },
      { method: "GET", path: "/.well-known/x402", price: "free" },
      { method: "GET", path: "/.well-known/mcp.json", price: "free" },
      { method: "GET", path: "/openapi.json", price: "free" },
      { method: "GET", path: "/llms.txt", price: "free" },
      ...PAID_ROUTES.flatMap((r) => r.methods.map((m) => ({ method: m, path: r.path, priceUsd: r.priceUsd, amountAtomic: r.amount }))),
      { method: "POST", path: "/mcp", price: "free for initialize/tools/list; tools/call $0.002 USDC" },
    ],
    mcp: {
      endpoint: origin + "/mcp",
      transport: "streamable-http",
      protocolVersion: "2025-06-18",
      tools: PAID_ROUTES.map((r) => ({
        name: r.tool,
        description: r.description,
        priceUsd: r.priceUsd,
        amountAtomic: r.amount,
        inputSchema: r.inputSchema,
      })),
    },
    license: "MIT",
  };
}

function buildMcpManifest(origin: string): Record<string, unknown> {
  return {
    name: SERVICE_NAME,
    version: SERVICE_VERSION,
    description: SERVICE_DESCRIPTION,
    transport: { type: "streamable-http", endpoint: origin + "/mcp" },
    endpoint: origin + "/mcp",
    protocolVersion: "2025-06-18",
    tools: PAID_ROUTES.map((r) => ({ name: r.tool, description: r.description, inputSchema: r.inputSchema, priceUsd: r.priceUsd })),
  };
}

function buildOpenApi(origin: string, env: Env): Record<string, unknown> {
  const paths: Record<string, unknown> = {
    "/health": { get: { summary: "Health", responses: { "200": { description: "OK" } } } },
    "/": { get: { summary: "Service card and x402 v2 discovery", responses: { "200": { description: "OK" } } } },
    "/.well-known/x402.json": { get: { summary: "x402 v2 discovery", responses: { "200": { description: "OK" } } } },
    "/openapi.json": { get: { summary: "OpenAPI 3.1 spec", responses: { "200": { description: "OK" } } } },
    "/mcp": {
      post: {
        summary: "MCP JSON-RPC 2.0 endpoint",
        responses: {
          "200": { description: "OK" },
          "402": { description: "Payment required for tools/call" },
          "503": { description: "PAY_TO_UNSET" },
        },
      },
    },
  };
  for (const r of PAID_ROUTES) {
    const props = (r.inputSchema.properties ?? {}) as Record<string, unknown>;
    const required = (r.inputSchema.required ?? []) as string[];
    const responses = {
      "200": { description: "OK" },
      "400": { description: "Invalid input" },
      "402": { description: "Payment required (" + r.priceUsd + " USDC)" },
      "502": { description: "Upstream RPC error" },
      "503": { description: "PAY_TO_UNSET" },
    };
    paths[r.path] = {
      get: {
        summary: r.description,
        parameters: Object.keys(props).map((name) => ({
          name,
          in: "query",
          required: required.includes(name),
          schema: props[name],
        })),
        responses,
      },
      post: {
        summary: r.description,
        requestBody: { required: false, content: { "application/json": { schema: r.inputSchema } } },
        responses,
      },
    };
  }
  return {
    openapi: "3.1.0",
    info: { title: SERVICE_NAME, version: SERVICE_VERSION, description: SERVICE_DESCRIPTION, license: { name: "MIT" } },
    servers: [{ url: origin }],
    paths,
    "x-x402": {
      x402Version: 2,
      network: NETWORK,
      asset: BASE_USDC,
      payTo: payToOrNull(env),
      facilitator: String(env.X402_FACILITATOR_URL || DEFAULT_FACILITATOR_URL),
    },
  };
}

export function buildLlmsTxt(origin: string): string {
  return [
    "# " + SERVICE_NAME,
    "",
    "> " + SERVICE_DESCRIPTION,
    "",
    "## Data source",
    "- Base Mainnet (eip155:8453) public read-only JSON-RPC, default " +
      DEFAULT_BASE_RPC_URL +
      " with fallback " +
      DEFAULT_BASE_RPC_FALLBACK_URL +
      " (override with BASE_RPC_URL / BASE_RPC_FALLBACK_URL).",
    "- Official Base Mainnet Basenames Registry: " + BASENAMES_REGISTRY + ".",
    "- Official Base Mainnet L2 Reverse Registrar: " + BASENAMES_REVERSE_REGISTRAR + ".",
    "",
    "## Payment (x402 v2)",
    "- Network: eip155:8453 (Base Mainnet), asset: USDC " + BASE_USDC + ", scheme: exact.",
    "- Paid routes and MCP tools/call fail closed with HTTP 503 PAY_TO_UNSET while X402_PAY_TO is unset.",
    "",
    "## Paid REST endpoints",
    ...PAID_ROUTES.map((r) => "- GET / POST " + origin + r.path + " ($" + r.priceUsd + ", " + r.amount + " atomic USDC)"),
    "",
    "## MCP JSON-RPC 2.0",
    "- Endpoint: POST " + origin + "/mcp",
    "- Free methods: initialize, notifications/initialized, ping, tools/list",
    "- Paid tools (tools/call): " + PAID_ROUTES.map((r) => r.tool + " ($" + r.priceUsd + ")").join(", "),
    "",
    "License: MIT, Copyright (c) 2026 LOUDTZU.",
    "",
  ].join("\n");
}

function rpcResult(id: unknown, result: unknown): Response {
  return jsonResponse({ jsonrpc: "2.0", id: id ?? null, result });
}

function rpcError(id: unknown, code: number, message: string, status = 400, data?: unknown): Response {
  return jsonResponse(
    { jsonrpc: "2.0", id: id ?? null, error: data === undefined ? { code, message } : { code, message, data } },
    status
  );
}

async function handleMcp(request: Request, env: Env, deps: WorkerDeps): Promise<Response> {
  if (request.method !== "POST") {
    return jsonResponse({ error: "METHOD_NOT_ALLOWED", message: "Use POST /mcp." }, 405, { Allow: "POST, OPTIONS" });
  }
  let body: { jsonrpc?: unknown; id?: unknown; method?: unknown; params?: unknown };
  try {
    body = (await request.json()) as typeof body;
  } catch {
    return rpcError(null, -32700, "Parse error: invalid JSON body", 400);
  }
  if (!body || typeof body !== "object" || Array.isArray(body)) return rpcError(null, -32600, "Invalid Request", 400);
  const id = body.id ?? null;
  const method = typeof body.method === "string" ? body.method : "";
  const params =
    body.params && typeof body.params === "object" && !Array.isArray(body.params)
      ? (body.params as Record<string, unknown>)
      : {};

  if (method === "initialize") {
    return rpcResult(id, {
      protocolVersion: "2025-06-18",
      capabilities: { tools: { listChanged: false } },
      serverInfo: { name: SERVICE_NAME, version: SERVICE_VERSION },
      instructions: "tools/call is x402-gated: resolve_base_name $0.002, reverse_resolve_base_address $0.002 USDC on Base mainnet.",
    });
  }
  if (method === "notifications/initialized" || method === "ping") {
    if (body.id === undefined && method === "notifications/initialized") {
      return new Response(null, { status: 202, headers: CORS_HEADERS });
    }
    return rpcResult(id, {});
  }
  if (method === "tools/list") {
    return rpcResult(id, {
      tools: PAID_ROUTES.map((r) => ({
        name: r.tool,
        description: r.description + " Price: " + r.priceUsd + " USDC per call.",
        inputSchema: r.inputSchema,
      })),
    });
  }
  if (method === "tools/call") {
    const toolName = typeof params.name === "string" ? params.name : "";
    const route = PAID_ROUTES.find((r) => r.tool === toolName);
    const gateRoute = route ?? PAID_ROUTES[0];
    return await withX402Payment({
      request,
      env,
      deps,
      amount: gateRoute.amount,
      description: "MCP tools/call: " + (toolName || "unknown"),
      resourceUrl: request.url,
      execute: async () => {
        if (!route) {
          return { response: rpcError(id, -32602, "Unknown tool: " + (toolName || "(missing name)"), 400), skipSettle: true };
        }
        const args =
          params.arguments && typeof params.arguments === "object" && !Array.isArray(params.arguments)
            ? (params.arguments as Record<string, unknown>)
            : {};
        try {
          const data = await runRoute(route, args, env, deps);
          return {
            response: rpcResult(id, {
              content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
              structuredContent: data,
              isError: false,
            }),
          };
        } catch (err) {
          if (err instanceof InputError) {
            return { response: rpcError(id, -32602, err.message, 400, { error: err.code, field: err.field }), skipSettle: true };
          }
          if (err instanceof RpcError) {
            return { response: rpcError(id, -32000, err.message, 502, { error: err.code }), skipSettle: true };
          }
          return { response: rpcError(id, -32603, err instanceof Error ? err.message : String(err), 500), skipSettle: true };
        }
      },
    });
  }
  return rpcError(id, -32601, "Method not found: " + method, 400);
}

export async function handleRequest(request: Request, env: Env = {}, deps: WorkerDeps = {}): Promise<Response> {
  if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS_HEADERS });
  const url = new URL(request.url);
  const path = url.pathname.length > 1 ? url.pathname.replace(/\/+$/, "") : "/";
  const origin = url.origin;

  if (path === "/health" && request.method === "GET") {
    return jsonResponse({
      ok: true,
      service: SERVICE_NAME,
      version: SERVICE_VERSION,
      network: NETWORK,
      chainId: CHAIN_ID,
      usdcContract: BASE_USDC,
      registry: BASENAMES_REGISTRY,
      reverseRegistrar: BASENAMES_REVERSE_REGISTRAR,
      rpcConfigured: Boolean(deps.rpcUrl || env.BASE_RPC_URL || DEFAULT_BASE_RPC_URL),
    });
  }
  if ((path === "/.well-known/x402.json" || path === "/.well-known/x402" || path === "/") && request.method === "GET") {
    return jsonResponse(buildDiscovery(origin, env));
  }
  if ((path === "/.well-known/mcp.json" || path === "/.well-known/mcp/server-card.json") && request.method === "GET") {
    return jsonResponse(buildMcpManifest(origin));
  }
  if (path === "/openapi.json" && request.method === "GET") {
    return jsonResponse(buildOpenApi(origin, env));
  }
  if (path === "/llms.txt" && request.method === "GET") {
    return new Response(buildLlmsTxt(origin), {
      status: 200,
      headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store", ...CORS_HEADERS },
    });
  }
  if (path === "/mcp") return await handleMcp(request, env, deps);

  const route = PAID_ROUTES.find((r) => r.path === path);
  if (route) {
    if (!route.methods.includes(request.method)) {
      return jsonResponse({ error: "METHOD_NOT_ALLOWED" }, 405, { Allow: "GET, POST, OPTIONS" });
    }
    return await withX402Payment({
      request,
      env,
      deps,
      amount: route.amount,
      description: route.description,
      resourceUrl: origin + route.path,
      execute: async () => {
        try {
          const params = await readParams(request);
          const data = await runRoute(route, params, env, deps);
          return { response: jsonResponse(data) };
        } catch (err) {
          return errorOutcome(err);
        }
      },
    });
  }
  return jsonResponse({ error: "NOT_FOUND", path }, 404);
}

export default {
  fetch(request: Request, env: Env = {}): Promise<Response> {
    return handleRequest(request, env);
  },
};
