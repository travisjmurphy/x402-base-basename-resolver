// Read-only live Base Mainnet RPC smoke check for x402-base-basename-resolver.
import { resolveBaseName, reverseResolveBaseAddress } from "../src/index.ts";

const jesse = await resolveBaseName("jesse.base.eth");
console.log("Forward jesse.base.eth:", JSON.stringify(jesse, null, 2));
if (!jesse.resolved || !jesse.address) throw new Error("Expected jesse.base.eth to resolve");

const base = await resolveBaseName("base.base.eth");
console.log("Forward base.base.eth:", JSON.stringify(base, null, 2));
if (!base.resolved || !base.address) throw new Error("Expected base.base.eth to resolve");

const rev = await reverseResolveBaseAddress(jesse.address);
console.log("Reverse jesse address:", JSON.stringify(rev, null, 2));
if (!rev.resolved || !rev.forwardVerified) throw new Error("Expected forwardVerified=true for jesse.base.eth");

console.log("Live Base Mainnet RPC smoke check PASSED.");
