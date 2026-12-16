import type { AuditEvent } from "../types.js";
import { canonicalJson, sha256 } from "./fingerprint.js";

/** Conventional prevHash for the first event in a chain. */
const GENESIS_HASH = "GENESIS";

/**
 * Hash one audit event into the chain. The digest covers the previous
 * event's hash plus the canonical encoding of every event field, so
 * editing, reordering, inserting, or deleting any event breaks every
 * subsequent link.
 */
export function hashAuditEvent(
  prevHash: string,
  event: Omit<AuditEvent, "hash" | "prevHash">,
): string {
  const payload = {
    id: event.id,
    ts: event.ts,
    type: event.type,
    server: event.server,
    tool: event.tool,
    decision: event.decision,
    detail: event.detail,
  };
  return sha256(`${prevHash}\n${canonicalJson(payload)}`);
}

/**
 * Verify a hash-chained audit log in stored order. The first event's
 * prevHash is the chain anchor (conventionally "GENESIS"); its own hash
 * must still recompute correctly. Every later event must point at the
 * previous event's hash and recompute correctly. An empty log is valid.
 */
export function verifyAuditChain(events: AuditEvent[]): boolean {
  let expectedPrev: string | undefined;
  for (const event of events) {
    if (expectedPrev !== undefined && event.prevHash !== expectedPrev) return false;
    if (!event.prevHash || !event.hash) return false;
    const recomputed = hashAuditEvent(event.prevHash, event);
    if (recomputed !== event.hash) return false;
    expectedPrev = event.hash;
  }
  return true;
}

export { GENESIS_HASH };
