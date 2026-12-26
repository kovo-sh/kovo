/**
 * C100 M2: the run's mandatory wire-event signing key.
 *
 * Every live `HostWireEventLog` seals its events with HMAC-SHA256 under one per-run key of exactly
 * {@link WIRE_EVENT_SIGNING_KEY_BYTES} bytes. The key is minted from the CSPRNG inside the host process and never leaves
 * it. A missing, empty, short, or zeroed (disposed) key is refused at the boundary, so an unsigned live log cannot be
 * constructed.
 */
import { randomBytes } from 'node:crypto'
import { defineContract, unreachable } from './core/contracts/index.ts'

/** Exact byte length of a run's wire-event signing key: the SHA-256 output length RFC 2104 sets as the key floor. */
const WIRE_EVENT_SIGNING_KEY_BYTES = 32

/** A validated per-run wire-event signing key: exactly 32 bytes, not all zero. */
export type WireEventSigningKey = Uint8Array & { readonly __brand: 'WireEventSigningKey' }

const SIGNING_KEY_USABLE = defineContract('core.host_fact.wire_signing_key_usable', 'soundness')

/**
 * `key` as a validated {@link WireEventSigningKey} (a private copy, so the caller's buffer can be zeroed without
 * affecting the log). The host mints every key itself, so a missing key, an empty or wrong-length key, or an all-zero
 * (disposed) one breaks a `soundness` contract, which throws.
 */
export function requireWireEventSigningKey(key: unknown): WireEventSigningKey {
  if (!(key instanceof Uint8Array))
    return unreachable(SIGNING_KEY_USABLE, { is_bytes: false, byte_length: null, zeroed: null })
  const zeroed = key.every(b => b === 0)
  if (key.byteLength !== WIRE_EVENT_SIGNING_KEY_BYTES || zeroed)
    return unreachable(SIGNING_KEY_USABLE, { is_bytes: true, byte_length: key.byteLength, zeroed })
  return Uint8Array.from(key) as WireEventSigningKey
}

/** A fresh CSPRNG per-run wire-event signing key. */
export function mintWireEventSigningKey(): WireEventSigningKey {
  return requireWireEventSigningKey(randomBytes(WIRE_EVENT_SIGNING_KEY_BYTES))
}
