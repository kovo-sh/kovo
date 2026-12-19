/**
 * `kovo.mint.callback({ reply })` (`layer: verify`): the host reads a realm `new Response(body, init)` as its
 * construction-time snapshot (`prove-sandbox-response.ts`), interpolates the round's sealed mint handles into the body
 * bytes, and seals the result as the live readback's declared reply. Only the round's `oobCanary` handles (a callback's
 * `.url` / `.inertUrl`) interpolate: a victim / password / FS canary handle is refused, so the broker never serves a
 * principal's secret plaintext to whoever fetches the live URL. The broker serves exactly those bytes (no dynamic
 * code on the listener) and records a digest-free `readback_served` receipt: the reply is Stage-1 provenance only, so
 * a 2-stage proof (an external DTD naming a second callback) still confirms only from Stage-2 broker evidence vs the
 * `inertUrl` twin in the untouched kernel `oob_custody` oracle.
 */
import {
  declaredReplyRejection,
  type DeclaredReadbackReply,
  SECRET_READBACK_REPLY,
} from '../../boundary/transport/canary-broker-readback-reply.ts'
import type { ReadbackReplyBody } from '../../boundary/transport/canary-broker-types.ts'
import { extractHandles, replaceHandlesRaw } from './prove-handle-subst.ts'
import { OOB_MINT_USAGE } from './prove-oob-custody.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import { realmResponseSnapshotOf } from './prove-sandbox-response.ts'

const REPLY_USAGE =
  "kovo.mint.callback({ reply: new Response(body, { headers: { 'content-type': 'application/xml-dtd' } }) }): " +
  'status 200, a content-type and no other header; the body may embed only kovo.mint.callback handles (a second ' +
  "callback's .url / .inertUrl); the live .url then serves it verbatim. " +
  OOB_MINT_USAGE

const refuse = (why: string): never => {
  throw new ProveSandboxApiMisuseError(`kovo.mint.callback: reply ${why}`, REPLY_USAGE)
}

/** The round mint-ledger fields a declared reply reads: the mint kind gates interpolation, the plaintext fills it. */
interface ReplyMintEntry {
  readonly kind: string
  readonly plaintext: string
}

/** The only mint kind a declared reply interpolates: a callback URL / inert twin (never a principal's secret). */
const REPLY_INTERPOLATED_KIND = 'oobCanary'

/**
 * Split a keyed `oobCanary` option bag into its readback reply (`secret` when `reply` is absent) and the remaining
 * carrier options. `mints` is the round's handle -> mint ledger: every handle in the body must be one of its
 * `oobCanary` entries.
 */
export function oobReplyOptionOf(
  mintOpts: Record<string, unknown> | undefined,
  mints: ReadonlyMap<string, ReplyMintEntry>,
): {
  readonly reply: ReadbackReplyBody
  readonly carrierOpts: Record<string, unknown> | undefined
} {
  if (mintOpts === undefined || !Object.hasOwn(mintOpts, 'reply')) {
    return { reply: SECRET_READBACK_REPLY, carrierOpts: mintOpts }
  }
  const { reply: raw, ...carrierOpts } = mintOpts
  return { reply: declaredReplyOf(raw, mints), carrierOpts }
}

function declaredReplyOf(
  raw: unknown,
  mints: ReadonlyMap<string, ReplyMintEntry>,
): DeclaredReadbackReply {
  const snap = realmResponseSnapshotOf(raw)
  if (snap === undefined) return refuse('must be a `new Response(...)` built in this script')
  if (snap.status !== 200) return refuse(`status must be 200 (got ${snap.status})`)
  if (snap.otherHeaderNames.length > 0) {
    return refuse(`must set only content-type (got ${snap.otherHeaderNames.join(', ')})`)
  }
  if (snap.contentType === null) return refuse('needs a content-type header')
  // Byte-exact handle swap: latin1 maps each byte to one code unit, so non-handle bytes survive untouched.
  const text = Buffer.from(snap.bodyBytes).toString('latin1')
  const named = extractHandles(text)
  const unknown = named.filter(h => !mints.has(h))
  if (unknown.length > 0)
    return refuse(`names handle(s) this round never minted: ${unknown.join(', ')}`)
  const secret = named.filter(h => mints.get(h)?.kind !== REPLY_INTERPOLATED_KIND)
  if (secret.length > 0) {
    const kinds = [...new Set(secret.map(h => mints.get(h)!.kind))].join(', ')
    return refuse(
      `may embed only kovo.mint.callback handles (.url / .inertUrl), got a ${kinds} handle`,
    )
  }
  const latin1Mints = new Map(
    [...mints]
      .filter(([, m]) => m.kind === REPLY_INTERPOLATED_KIND)
      .map(([h, m]) => [h, { plaintext: Buffer.from(m.plaintext).toString('latin1') }]),
  )
  const bodyBytes = new Uint8Array(Buffer.from(replaceHandlesRaw(text, latin1Mints), 'latin1'))
  const declared: DeclaredReadbackReply = {
    kind: 'declared',
    bodyBytes,
    contentType: snap.contentType,
  }
  const why = declaredReplyRejection(declared)
  return why === null ? declared : refuse(why)
}
