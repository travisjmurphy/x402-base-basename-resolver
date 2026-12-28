// x402 v2 payment gate for x402-base-basename-resolver. Pure Web Standards, zero dependencies.
// - Fail closed HTTP 503 PAY_TO_UNSET when X402_PAY_TO is unset or not a valid 0x 40-hex address.
// - Unpaid -> HTTP 402 with base64 JSON PAYMENT-REQUIRED header and matching JSON body.
// - Paid (PAYMENT-SIGNATURE / X-PAYMENT) -> facilitator /verify, run handler, /settle only on usable 2xx JSON.

import { BASE_USDC, NETWORK, type FetchLike } from "./basenames.ts";
// @ts-ignore -- plain JS helper copied from x402-settlement-check (pure Web Crypto CDP JWT signer)
import { createCdpAuthHeaders } from "./cdp-jwt.js";

export const DEFAULT_FACILITATOR_URL = "https://api.cdp.coinbase.com/platform/v2/x402";

export const CORS_HEADERS: Record<string, string> = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, PAYMENT-SIGNATURE, X-PAYMENT, MCP-Protocol-Version",
  "Access-Control-Expose-Headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-PAYMENT-RESPONSE",
};

export interface Env {
  X402_PAY_TO?: string;
  X402_FACILITATOR_URL?: string;
  X402_NETWORK?: string;
  BASE_RPC_URL?: string;
  CDP_API_KEY_ID?: string;
  CDP_API_KEY_SECRET?: string;
}

export interface PaymentDeps {
  facilitatorFetchImpl?: FetchLike;
}

export function jsonResponse(body: unknown, status = 200, extraHeaders: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...CORS_HEADERS,
      ...extraHeaders,
    },
  });
}

export function encodeBase64Json(obj: unknown): string {
  const bytes = new TextEncoder().encode(JSON.stringify(obj));
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

export function decodeBase64Json(b64: string): unknown {
  const bin = atob(b64.trim().replace(/-/g, "+").replace(/_/g, "/"));
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return JSON.parse(new TextDecoder().decode(bytes));
}

export interface PayToCheck {
  ok: boolean;
  payTo: string;
  reason?: string;
}

export function validatePayTo(raw: unknown): PayToCheck {
  const v = typeof raw === "string" ? raw.trim() : "";
  if (!v) return { ok: false, payTo: "", reason: "X402_PAY_TO is not set" };
  if (!/^0x[0-9a-fA-F]{40}$/.test(v)) return { ok: false, payTo: "", reason: "X402_PAY_TO is not a valid 0x-prefixed 20-byte hex address" };
  if (/^0x0{40}$/.test(v)) return { ok: false, payTo: "", reason: "X402_PAY_TO is the zero address" };
  return { ok: true, payTo: v };
}

export function payToUnsetResponse(check: PayToCheck): Response {
  return jsonResponse(
    {
      error: "PAY_TO_UNSET",
      code: "PAY_TO_UNSET",
      reason: check.reason ?? "X402_PAY_TO is not set",
      settled: false,
    },
    503
  );
}

export interface PaymentRequirements {
  scheme: "exact";
  network: string;
  amount: string;
  asset: string;
  payTo: string;
  maxTimeoutSeconds: number;
  extra: { name: string; version: string };
}

export function buildPaymentRequirements(payTo: string, amount: string): PaymentRequirements {
  return {
    scheme: "exact",
    network: NETWORK,
    amount,
    asset: BASE_USDC,
    payTo,
    maxTimeoutSeconds: 300,
    extra: { name: "USD Coin", version: "2" },
  };
}

export interface PaymentRequired {
  x402Version: 2;
  error: string;
  resource: { url: string; description: string; mimeType: string };
  accepts: PaymentRequirements[];
}

export function buildPaymentRequired(url: string, description: string, payTo: string, amount: string, error = "Payment required"): PaymentRequired {
  return {
    x402Version: 2,
    error,
    resource: { url, description, mimeType: "application/json" },
    accepts: [buildPaymentRequirements(payTo, amount)],
  };
}

export function create402Response(pr: PaymentRequired): Response {
  return jsonResponse(pr, 402, { "PAYMENT-REQUIRED": encodeBase64Json(pr) });
}

function isCdpHost(url: string): boolean {
  try {
    return new URL(url).hostname.toLowerCase() === "api.cdp.coinbase.com";
  } catch {
    return false;
  }
}

async function facilitatorHeaders(env: Env, url: string): Promise<Record<string, string>> {
  const headers: Record<string, string> = { "content-type": "application/json", accept: "application/json" };
  if (env.CDP_API_KEY_ID && env.CDP_API_KEY_SECRET) {
    const auth = (await createCdpAuthHeaders({ keyId: env.CDP_API_KEY_ID, keySecret: env.CDP_API_KEY_SECRET, method: "POST", url })) as Record<string, string>;
    Object.assign(headers, auth);
  }
  return headers;
}

export interface ResourceOutcome {
  response: Response;
  skipSettle?: boolean;
}

export interface GateInput {
  request: Request;
  env: Env;
  deps?: PaymentDeps;
  amount: string;
  description: string;
  resourceUrl: string;
  execute: () => Promise<ResourceOutcome>;
}

export async function withX402Payment(input: GateInput): Promise<Response> {
  const { request, env, amount, description, resourceUrl, execute } = input;
  const deps = input.deps ?? {};
  const payToCheck = validatePayTo(env.X402_PAY_TO);
  if (!payToCheck.ok) return payToUnsetResponse(payToCheck);

  const paymentHeader = request.headers.get("PAYMENT-SIGNATURE") ?? request.headers.get("X-PAYMENT");
  if (!paymentHeader) {
    return create402Response(buildPaymentRequired(resourceUrl, description, payToCheck.payTo, amount));
  }

  let paymentPayload: unknown;
  try {
    paymentPayload = decodeBase64Json(paymentHeader);
    if (!paymentPayload || typeof paymentPayload !== "object") throw new Error("payment payload must be a JSON object");
  } catch (err) {
    return create402Response(
      buildPaymentRequired(resourceUrl, description, payToCheck.payTo, amount, "Malformed payment header: " + (err instanceof Error ? err.message : String(err)))
    );
  }

  const facilitatorUrl = String(env.X402_FACILITATOR_URL || DEFAULT_FACILITATOR_URL).replace(/\/+$/, "");
  if (isCdpHost(facilitatorUrl) && !(env.CDP_API_KEY_ID && env.CDP_API_KEY_SECRET)) {
    return jsonResponse(
      {
        error: "facilitator_auth_unconfigured",
        code: "FACILITATOR_AUTH_UNCONFIGURED",
        message: "CDP facilitator requires CDP_API_KEY_ID and CDP_API_KEY_SECRET secrets",
        settled: false,
      },
      503
    );
  }
  const fetchImpl = deps.facilitatorFetchImpl ?? (globalThis.fetch as FetchLike);
  const paymentRequirements = buildPaymentRequirements(payToCheck.payTo, amount);
  const facilitatorBody = JSON.stringify({ x402Version: 2, paymentPayload, paymentRequirements });

  type VerifyData = { isValid?: boolean; invalidReason?: string; error?: string; payer?: string };
  let verifyData: VerifyData | null = null;
  const verifyUrl = facilitatorUrl + "/verify";
  try {
    const res = await fetchImpl(verifyUrl, { method: "POST", headers: await facilitatorHeaders(env, verifyUrl), body: facilitatorBody });
    verifyData = (await res.json().catch(() => null)) as VerifyData | null;
    if (!res.ok || !verifyData?.isValid) {
      return create402Response(
        buildPaymentRequired(resourceUrl, description, payToCheck.payTo, amount, verifyData?.invalidReason ?? verifyData?.error ?? "Payment verification failed")
      );
    }
  } catch (err) {
    return jsonResponse({ error: "Facilitator verification error: " + (err instanceof Error ? err.message : String(err)), settled: false }, 503);
  }

  let outcome: ResourceOutcome;
  try {
    outcome = await execute();
  } catch (err) {
    return jsonResponse({ error: "Handler failed: " + (err instanceof Error ? err.message : String(err)), settled: false }, 503);
  }
  if (outcome.skipSettle || outcome.response.status < 200 || outcome.response.status >= 300) {
    return outcome.response;
  }
  const responseBytes = new Uint8Array(await outcome.response.arrayBuffer());
  try {
    JSON.parse(new TextDecoder().decode(responseBytes));
  } catch {
    return jsonResponse({ error: "upstream_unusable_response", settled: false }, 503);
  }

  type SettleData = { success?: boolean; transaction?: string; txHash?: string; network?: string; payer?: string; errorReason?: string; error?: string };
  let settleData: SettleData | null = null;
  const settleUrl = facilitatorUrl + "/settle";
  try {
    const res = await fetchImpl(settleUrl, { method: "POST", headers: await facilitatorHeaders(env, settleUrl), body: facilitatorBody });
    settleData = (await res.json().catch(() => null)) as SettleData | null;
    if (!res.ok || !settleData?.success) {
      return create402Response(
        buildPaymentRequired(resourceUrl, description, payToCheck.payTo, amount, settleData?.errorReason ?? settleData?.error ?? "Payment settlement failed")
      );
    }
  } catch (err) {
    return jsonResponse({ error: "Facilitator settlement error: " + (err instanceof Error ? err.message : String(err)), settled: false }, 503);
  }

  const inner = (paymentPayload as { payload?: { authorization?: { from?: string } } }).payload;
  const settlement = {
    success: true,
    transaction: settleData.transaction ?? settleData.txHash ?? "",
    network: settleData.network ?? NETWORK,
    payer: settleData.payer ?? verifyData?.payer ?? inner?.authorization?.from ?? "",
    payTo: payToCheck.payTo,
  };
  const headers = new Headers(outcome.response.headers);
  const encoded = encodeBase64Json(settlement);
  headers.set("PAYMENT-RESPONSE", encoded);
  headers.set("X-PAYMENT-RESPONSE", encoded);
  for (const [k, v] of Object.entries(CORS_HEADERS)) if (!headers.has(k)) headers.set(k, v);
  return new Response(responseBytes, { status: outcome.response.status, headers });
}
