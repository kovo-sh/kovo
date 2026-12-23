/**
 * C100 M2: the run's mandatory wire-event signing key.
 *
 * Every live `HostWireEventLog` seals its events with HMAC-SHA256 under one per-run key of exactly
 * {@link WIRE_EVENT_SIGNING_KEY_BYTES} bytes. The key is minted from the CSPRNG inside the host process and never leaves
 * it. A missing, empty, short, or zeroed (disposed) key is refused at the boundary, so an unsigned live log cannot be
 * constructed.
 */
import { randomBytes } from 'node:crypto'
import { assertInvariant } from './core/fx/assert-invariant.ts'

/** Exact byte length of a run's wire-event signing key: the SHA-256 output length RFC 2104 sets as the key floor. */
const WIRE_EVENT_SIGNING_KEY_BYTES = 32

/** A validated per-run wire-event signing key: exactly 32 bytes, not all zero. */
export type WireEventSigningKey = Uint8Array & { readonly __brand: 'WireEventSigningKey' }

/**
 * `key` as a validated {@link WireEventSigningKey} (a private copy, so the caller's buffer can be zeroed without
 * affecting the log). Throws `TypeError` on a missing key, an empty or wrong-length key, or an all-zero key. The host
 * mints every key itself, so a bad one is also a violated host invariant (`assertInvariant`).
 */
export function requireWireEventSigningKey(key: unknown): WireEventSigningKey {
  const isBytes = key instanceof Uint8Array
  assertInvariant(
    isBytes && key.byteLength === WIRE_EVENT_SIGNING_KEY_BYTES && key.some(b => b !== 0),
    'host_fact.wire_signing_key_usable',
    { isBytes, byteLength: isBytes ? key.byteLength : null },
  )
  if (!(key instanceof Uint8Array))
    throw new TypeError('live wire custody requires a per-run signing key (none given)')
  if (key.byteLength !== WIRE_EVENT_SIGNING_KEY_BYTES)
    throw new TypeError(
      `live wire custody requires a ${WIRE_EVENT_SIGNING_KEY_BYTES}-byte signing key (got ${key.byteLength})`,
    )
  if (key.every(b => b === 0))
    throw new TypeError('live wire custody refuses an all-zero (disposed) signing key')
  return Uint8Array.from(key) as WireEventSigningKey
}

/** A fresh CSPRNG per-run wire-event signing key. */
export function mintWireEventSigningKey(): WireEventSigningKey {
  return requireWireEventSigningKey(randomBytes(WIRE_EVENT_SIGNING_KEY_BYTES))
}
