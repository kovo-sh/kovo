/**
 * C94 M6: key-safe `oob_custody` Kernel-Input Snapshot capsule. The live kernel input carries the collector's raw
 * `hmacKey`; a persisted capsule NEVER does. Capture replaces the key with per-token MAC verification verdicts judged by
 * the kernel's own verifier (`verifySignedOobCustodyToken`): which recorded arm binding (run, exchange, origin,
 * issued-at) each kernel-format token is signed for under the live key, plus the key's strength class.
 *
 * Hydrate re-signs every `signed` token under a fixed, public replay key with the same binding and rewrites each exact
 * occurrence of the original token (arm tokens, collector hits, receipts, the replay ledger) to its re-signed form; an
 * `unsigned` token stays verbatim (it fails the replay key exactly as it failed the live one). The unchanged kernel
 * therefore re-derives the live verdict offline at `$0` with no secret at rest. The replay key is diagnostic-only:
 * capsules never feed a finding, receipt, or verdict.
 */
import { createHash, createHmac } from 'node:crypto'
import { verifySignedOobCustodyToken } from '../../kernel/oracles/flow-canary.ts'
import type { OobCarrierArm, OobCustodyInput } from '../../kernel/oracles/oob-custody.ts'

/** The kernel-format token scheme the kernel re-derives (`kovo-oob1.<issuedAtMs>.<b64url HMAC>`). */
const KERNEL_TOKEN_SCHEME = 'kovo-oob1'

/** Strength class of the live key as the kernel judged it (`weak` => every token check is `oob_weak_key`). */
export type KisOobKeyClass = 'strong' | 'weak'

/** One token's MAC verdict under the live key: the arm binding it verifies for, or none. */
export type KisOobMacVerdict =
  | {
      readonly kind: 'signed'
      readonly token: string
      readonly exchangeId: string
      readonly origin: string
      readonly issuedAtMs: number
    }
  | { readonly kind: 'unsigned'; readonly token: string }

/** The persisted stand-in for `hmacKey`: verdicts only, never key bytes. */
export interface KisOobMacCustody {
  readonly keyClass: KisOobKeyClass
  readonly verdicts: readonly KisOobMacVerdict[]
}

/** The persisted `oob_custody` kernel input: the exact input minus `hmacKey`, plus its MAC custody. */
export type KisOobCustodyInput = Omit<OobCustodyInput, 'hmacKey'> & {
  readonly hmacKey?: never
  readonly macCustody: KisOobMacCustody
}

const isRec = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

/** The input's carrier arms (probe, then the inert control twin when present and object-shaped). */
function armsOf(input: Pick<OobCustodyInput, 'probe' | 'inertControl'>): OobCarrierArm[] {
  return [input.probe, input.inertControl].filter((a): a is OobCarrierArm => isRec(a))
}

/** Every string token the kernel input names (arm tokens, collector hits, receipts, the replay ledger). */
function tokensOf(input: Omit<OobCustodyInput, 'hmacKey'>): string[] {
  const out = new Set<string>()
  const add = (v: unknown) => {
    if (typeof v === 'string' && v) out.add(v)
  }
  for (const arm of armsOf(input)) {
    add(arm.token)
    if (Array.isArray(arm.oobHits)) for (const h of arm.oobHits) if (isRec(h)) add(h.token)
  }
  if (input.consumedTokens instanceof Set) for (const t of input.consumedTokens) add(t)
  const b = input.boundary
  if (isRec(b)) {
    if (isRec(b.readback) && isRec(b.readback.receipt)) add(b.readback.receipt.token)
    if (Array.isArray(b.imdsReceipts)) for (const r of b.imdsReceipts) if (isRec(r)) add(r.token)
    const d = b.directInternalControl
    if (isRec(d)) {
      add(d.sentinelToken)
      if (Array.isArray(d.listenerReceipts))
        for (const r of d.listenerReceipts) if (isRec(r)) add(r.token)
    }
  }
  return [...out]
}

/** Values the sanitizer must keep verbatim: every token plus the Tier A host-held readback secret. */
export function oobCapsuleCanaryValues(input: KisOobCustodyInput): string[] {
  const secret = isRec(input.boundary?.readback)
    ? input.boundary.readback.responseSecret
    : undefined
  return [...tokensOf(input), ...(typeof secret === 'string' && secret ? [secret] : [])]
}

const issuedAtOf = (token: string): number | null => {
  const parts = token.split('.')
  const at = parts.length === 3 && parts[0] === KERNEL_TOKEN_SCHEME ? Number(parts[1]) : Number.NaN
  return Number.isSafeInteger(at) ? at : null
}

/** The kernel's own verifier, at the token's issue instant with an empty replay ledger (MAC + binding only). */
function verifiesFor(
  token: string,
  issuedAtMs: number,
  runId: string,
  arm: OobCarrierArm,
  key: OobCustodyInput['hmacKey'],
): boolean {
  return verifySignedOobCustodyToken(token, {
    runNonce: runId,
    probeExchangeId: arm.exchangeId,
    targetOrigin: arm.origin,
    hmacKey: key,
    receivedAtMs: issuedAtMs,
    consumedTokens: new Set<string>(),
  }).ok
}

/** Kernel strength class of a key: a well-formed probe binding reaches the key gate only through the kernel itself. */
function keyClassOf(key: OobCustodyInput['hmacKey']): KisOobKeyClass {
  const probe = `${KERNEL_TOKEN_SCHEME}.${'0'.repeat(13)}.${'A'.repeat(43)}`
  const code = verifySignedOobCustodyToken(probe, {
    runNonce: 'kis-key-class',
    probeExchangeId: 'kis-key-class',
    targetOrigin: 'http://kis-key-class.invalid',
    hmacKey: key,
    receivedAtMs: 0,
    consumedTokens: new Set<string>(),
  }).reasonCode
  return code === 'oob_weak_key' ? 'weak' : 'strong'
}

/** Capture: drop `hmacKey`, keep one MAC verdict per named token. Never throws on a malformed live input. */
export function sealOobCustodyMacCustody(input: OobCustodyInput): KisOobCustodyInput {
  const { hmacKey, ...rest } = input
  const runId = typeof input.runId === 'string' ? input.runId : ''
  const arms = armsOf(input)
  const verdicts = tokensOf(rest).map((token): KisOobMacVerdict => {
    const issuedAtMs = issuedAtOf(token)
    const arm =
      issuedAtMs === null
        ? undefined
        : arms.find(a => verifiesFor(token, issuedAtMs, runId, a, hmacKey))
    return arm && issuedAtMs !== null
      ? { kind: 'signed', token, exchangeId: arm.exchangeId, origin: arm.origin, issuedAtMs }
      : { kind: 'unsigned', token }
  })
  return { ...rest, macCustody: { keyClass: keyClassOf(hmacKey), verdicts } }
}

// kovo-cap: physical:KIS_OOB_REPLAY_KEY_BYTES — 32-byte public replay key (sha256 of a fixed label; never a secret).
const REPLAY_KEY = createHash('sha256').update('kovo-kis-oob-replay-key/v1').digest()
// kovo-cap: physical:KIS_OOB_REPLAY_KEY_BYTES — an all-zero key the kernel classes `oob_weak_key` (weak live keys).
const WEAK_REPLAY_KEY = new Uint8Array(32)

/** The kernel-format token for a binding under the replay key (the same message the kernel re-derives). */
function resign(v: Extract<KisOobMacVerdict, { kind: 'signed' }>, runId: string): string {
  let origin = ''
  try {
    origin = new URL(v.origin).origin
  } catch (err) {
    if (!(err instanceof TypeError)) throw err
  }
  const issuedAt = String(v.issuedAtMs).padStart(13, '0')
  const sig = createHmac('sha256', REPLAY_KEY)
    .update([KERNEL_TOKEN_SCHEME, runId, v.exchangeId, origin, issuedAt].join('\0'))
    .digest('base64url')
  return `${KERNEL_TOKEN_SCHEME}.${issuedAt}.${sig}`
}

/** Deep copy rewriting every string leaf (and `Set` member) that exactly equals a re-signed token. */
function rewriteTokens<T>(value: T, map: ReadonlyMap<string, string>): T {
  const walk = (v: unknown): unknown => {
    if (typeof v === 'string') return map.get(v) ?? v
    if (v instanceof Set) return new Set([...v].map(walk))
    if (Array.isArray(v)) return v.map(walk)
    if (isRec(v)) return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, walk(x)]))
    return v
  }
  return walk(value) as T
}

/** Hydrate: the native kernel input under the replay key, every signed token re-signed for its recorded binding. */
export function hydrateOobCustodyMacCustody(capsule: KisOobCustodyInput): OobCustodyInput {
  const { macCustody, ...rest } = capsule
  const map = new Map<string, string>()
  for (const v of macCustody.verdicts)
    if (v.kind === 'signed') map.set(v.token, resign(v, rest.runId))
  const hmacKey = macCustody.keyClass === 'strong' ? REPLAY_KEY : WEAK_REPLAY_KEY
  return { ...rewriteTokens(rest, map), hmacKey }
}

/** Parse gate: a persisted capsule carries MAC custody and no key material at all (fail closed otherwise). */
export function isKisOobCustodyCapsule(v: unknown): v is KisOobCustodyInput {
  if (!isRec(v) || Object.hasOwn(v, 'hmacKey') || !isRec(v.macCustody)) return false
  const m = v.macCustody
  if ((m.keyClass !== 'strong' && m.keyClass !== 'weak') || !Array.isArray(m.verdicts)) return false
  return m.verdicts.every(
    x =>
      isRec(x) &&
      typeof x.token === 'string' &&
      (x.kind === 'unsigned' ||
        (x.kind === 'signed' &&
          typeof x.exchangeId === 'string' &&
          typeof x.origin === 'string' &&
          Number.isSafeInteger(x.issuedAtMs))),
  )
}

/** Sanitize the host-recorded planes (tokens / readback secret are kept by the caller's canary-preserving `str`). */
export function sanitizeKisOobCustodyInput(
  c: KisOobCustodyInput,
  str: (v: string) => string,
): KisOobCustodyInput {
  const b = c.boundary
  if (!isRec(b)) return c
  const readback = b.probeReadback
  const direct = b.directInternalControl
  return {
    ...c,
    boundary: {
      ...b,
      probeRequestText: str(b.probeRequestText),
      probeResponseBody: str(b.probeResponseBody),
      controlRequestText: str(b.controlRequestText),
      controlResponseBody: str(b.controlResponseBody),
      ...(isRec(direct)
        ? { directInternalControl: { ...direct, requestText: str(direct.requestText) } }
        : {}),
      ...(isRec(readback)
        ? {
            probeReadback: {
              ...readback,
              requestText: str(readback.requestText),
              responseText: str(readback.responseText),
            },
          }
        : {}),
    },
  }
}
