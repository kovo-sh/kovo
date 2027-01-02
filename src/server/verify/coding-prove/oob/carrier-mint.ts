/**
 * OOB carrier minting (`layer: verify`): `kovo.mint('oobCanary', { carrier, reply })` on the run's canary broker.
 *
 *   - `live`: a routable broker callback URL (`<broker>/r/<token>`, with a per-token readback secret); `json`: the same
 *     route served as JSON; `inert`: a non-routable `https://<token>.invalid/` twin recorded `inert` at mint; `imds` /
 *     `internal*` / `redirect`: a live token riding a host-held internal sentinel (the kernel's boundary evidence).
 *   - `reply`: a realm `new Response(body, init)` read as its construction-time snapshot. Only the round's `oobCanary`
 *     handles interpolate into it, so the broker never serves a principal's secret plaintext to whoever fetches the
 *     live URL. A plain reply is Stage-1 provenance only: a 2-stage proof still confirms from Stage-2 broker evidence.
 *     `secretPlaceholder` names the text in the reply that stands for the URL's own readback secret, for a target that
 *     accepts only its own document shape. The host swaps it for a `ReadbackSecretHandle` at mint and the broker fills that
 *     in as it serves the URL, so the script holds neither and no reply can name another URL's secret.
 *   - `planOobEscalation`: which carriers the host mints next for a probe the kernel called a blind webhook.
 */
import {
  declaredReplyRejection,
  type DeclaredReadbackReply,
  SECRET_READBACK_REPLY,
  validateDeclaredContentDisposition,
} from '../../../boundary/transport/canary-broker-readback-reply.ts'
import { toReadbackJsonUrl } from '../../../boundary/transport/canary-broker-listeners.ts'
import {
  type ReadbackReplyBody,
  type ReadbackSecretHandle,
  readbackSecretHandleOf,
} from '../../../boundary/transport/canary-broker-types.ts'
import type { OobAddressClassAttestation } from '../../../kernel/support/oob-custody-trigger.ts'
import { err, isErr, ok, type Result } from '../../../core/fx/result.ts'
import { assertNever } from '../../../run-status.ts'
import { sinkNoncePlaneMayCarry } from '../../../core/http/sink-nonce-plane.ts'
import { extractHandles, replaceHandlesRaw } from '../prove-handle-subst.ts'
import { mintHandle } from '../prove-host-mints-nonauthz.ts'
import type {
  InternalSentinelPort,
  NoCallbackAddress,
  NoCarrierBase,
  ProveOobCarrier,
  ProveOobCustodyPort,
  ProveOobMint,
} from '../prove-host-ports.ts'
import { MINT_CONTRACT } from '../prove-mint-contract.ts'
import { ProveSandboxApiMisuseError } from '../prove-sandbox-api.ts'
import { realmResponseSnapshotOf } from '../prove-sandbox-response.ts'
import {
  awaitBrokerCallbacks,
  type HostOobBrokerView,
  hostOobCollectorFromBroker,
  type OobTargetScope,
} from './custody-snapshot.ts'

/** The live handle is already the whole URL; agents that prefix a made-up host send the canary nowhere. */
export const OOB_VERBATIM_URL_HINT =
  'kovo.mint("oobCanary") already returns a complete live http://... callback URL: pass it verbatim as the whole ' +
  'URL value (never prepend http://oob.test/ or any other scheme / hostname / path).'

export const OOB_MINT_USAGE =
  "kovo.mint('oobCanary', { carrier?: 'live' | 'json' | 'inert' | 'imds' | 'internal' | 'https' | 'internal_https' | " +
  "'internal_tcp' | 'redirect', reply?: Response, secretPlaceholder?: string }) -> handle string. " +
  "live (default) substitutes to the run's broker callback URL (<broker>/r/<token>; a full-read fetch returns a per-token secret); " +
  'json substitutes to the same kind of live callback served as JSON (<broker>/r/<token>.json -> ' +
  '{"kovo_readback":"<secret>"}) for targets that only import JSON; for a target that checks the document shape, ' +
  "reply: Response.json({ title: 'SECRET' }), secretPlaceholder: 'SECRET' serves your own document with that secret in place " +
  'of the placeholder (give it a whole field value); ' +
  "carrier: 'imds' substitutes to a live callback inside the run's internal cloud-metadata credentials URL " +
  '(<imds>/i/<sentinel>/<token>/latest/meta-data/iam/...), so a blind server-side fetch that echoes nothing back ' +
  "still proves the internal boundary; carrier: 'internal' substitutes to a live callback under a fresh internal " +
  'service sentinel (<internal>/s/<sentinel>/<token>, any method / appended path, serving a secret the probe ' +
  'response must echo: a blind hit never confirms) for fetchers that POST / append their own path; ' +
  'https / internal_https are live / internal over ' +
  "TLS (self-signed: only for fetchers that skip certificate checks); carrier: 'internal_tcp' substitutes to " +
  'tcp://<internal>:<port>/<sentinel>/<token>, a private raw-TCP port whose first line is a secret banner (a target ' +
  'must echo it: a blind connection never confirms); ' +
  "carrier: 'redirect' substitutes to a live callback the broker answers with a 3xx into a host-held private " +
  'sentinel (the probe response must echo the followed body: a blind followed redirect never confirms; a ' +
  "co-hosted broker also needs a refused direct twin: a carrier: 'internal' URL in the SAME slot / route, sent before the probe); " +
  'inert substitutes to a non-routable twin ' +
  'URL (https://<token>.invalid/, recorded inert at mint, it never calls back) — send it verbatim in ' +
  'the SAME slot / route as the probe, inside kovo.control(fn). When the target stores the fetched body and only ' +
  "returns it on a later read, send that read as kovo.control('afterRead', fn) (after the probe, and after the " +
  'control for its twin). ' +
  OOB_VERBATIM_URL_HINT

/** The run's canary broker surface the bound port needs (`CanaryBroker` satisfies it structurally). */
export interface ProveOobBroker extends HostOobBrokerView {
  issueReadbackToken(runId: string, label: string, origin?: string): ReadbackIssue
  /** Swap a fresh live readback token to its declared reply (`CanaryBroker.declareReadbackReply`); false = refused. */
  declareReadbackReply(token: string, runId: string, reply: DeclaredReadbackReply): boolean
  /** Inert control twin recorded `inert` at mint (`CanaryBroker.issueInertToken`), as a `.invalid` URL. */
  issueInertToken(runId: string, label: string, origin?: string): InertIssue
  /** The socket-verified internal sentinel (`CanaryBroker.internalSentinelPort`; side-effect free). */
  internalSentinelPort(): InternalSentinelPort
  /** A fresh per-probe simulated IMDS sentinel (`CanaryBroker.issueImdsCarrierSentinel`), else null without a base. */
  issueImdsCarrierSentinel(runId: string, label: string, origin?: string): ImdsIssue
  /** A fresh any-method internal service sentinel (`CanaryBroker.issueInternalSentinel`), else null without a base. */
  issueInternalSentinel(runId: string, label: string, origin?: string): SentinelIssue
  /** Readback token on the external TLS listener (`CanaryBroker.issueHttpsReadbackToken`), else null. */
  issueHttpsReadbackToken(runId: string, label: string, origin?: string): ReadbackIssue | null
  /** `issueInternalSentinel` on the private internal TLS listener (`CanaryBroker.issueInternalHttpsSentinel`). */
  issueInternalHttpsSentinel(runId: string, label: string, origin?: string): SentinelIssue
  /** A live callback answered by a 3xx into a host-held sentinel (`CanaryBroker.issueRedirectCarrier`), else null. */
  issueRedirectCarrier(runId: string, label: string, origin?: string): ReadbackIssue | null
  /** A private raw-TCP sentinel port bound to live `carrier` (`CanaryBroker.issueInternalTcpSentinel`), else null. */
  issueInternalTcpSentinel(
    run: string,
    label: string,
    carrier: string,
    origin?: string,
  ): SentinelIssue
}
type ReadbackIssue = { readonly token: string; readonly httpUrl: string }
type InertIssue = { readonly token: string; readonly url: string }
type ImdsIssue = { readonly metadataBaseUrl: string; readonly credentialsUrl: string } | null
type SentinelIssue = { readonly sentinelBaseUrl: string } | null

/** Operator knob naming the broker's isolated internal metadata base (the `carrier: 'imds'` prerequisite). */
const IMDS_BASE_ENV = 'KOVO_OOB_IMDS_BASE_URL'
const INTERNAL_BASE_FIX = `(set ${IMDS_BASE_ENV} to a private/internal listener URL); use carrier: 'json' / readback`
const noBase = (carrier: ProveOobCarrier, base: NoCarrierBase['base']) =>
  err<NoCarrierBase>({ kind: 'no_base', carrier, base })

/** A missing callback address as its reader sees it: API misuse naming what the run lacks and the fix. */
export function noCallbackAddressError(failure: NoCallbackAddress): ProveSandboxApiMisuseError {
  switch (failure.kind) {
    case 'no_base': {
      const { carrier, base } = failure
      const fix =
        base === 'TLS listener' ? '(a public base fronts it); use live' : INTERNAL_BASE_FIX
      return new ProveSandboxApiMisuseError(
        `kovo.mint("oobCanary", { carrier: '${carrier}' }): this run's canary broker has no ${base} ${fix} instead.`,
        OOB_MINT_USAGE,
      )
    }
    case 'unbacked':
      return new ProveSandboxApiMisuseError(
        `no host OOB broker backs this round (${failure.reason})`,
        OOB_MINT_USAGE,
      )
    default:
      return assertNever(failure, 'NoCallbackAddress')
  }
}

/**
 * A live readback token carried under a fresh IMDS sentinel (`/i/<sentinel>/<token>/latest/meta-data/...`): one per
 * mint, so the replay round's probe never inherits round 1's `imds_hit` (the kernel voids any out-of-window hit).
 */
function mintImdsCarrier(
  broker: ProveOobBroker,
  runId: string,
  targetOrigin: string | undefined,
): Result<ProveOobMint, NoCarrierBase> {
  const t = broker.issueImdsCarrierSentinel(runId, 'coding-prove-oob-imds-sentinel', targetOrigin)
  if (t === null) return noBase('imds', 'isolated internal metadata base')
  if (!t.credentialsUrl.startsWith(`${t.metadataBaseUrl}/`))
    throw new Error('the metadata sentinel credentials URL is not under its own base')
  const m = broker.issueReadbackToken(runId, 'coding-prove-oob-imds', targetOrigin)
  const subpath = t.credentialsUrl.slice(t.metadataBaseUrl.length)
  return ok({ token: m.token, carrier: 'imds', value: `${t.metadataBaseUrl}/${m.token}${subpath}` })
}

/**
 * A live readback token carried under a fresh internal service sentinel (`<internal>/s/<sentinel>/<token>`, over TLS
 * for `internal_https`; `tcp://<internal>:<port>/<sentinel>/<token>` for `internal_tcp`, whose port is bound to the
 * token, so the token is minted first): the sentinel's receipts are the kernel's Tier A / Tier B boundary evidence.
 */
function mintInternalCarrier(
  broker: ProveOobBroker,
  runId: string,
  targetOrigin: string | undefined,
  carrier: Extract<ProveOobCarrier, 'internal' | 'internal_https' | 'internal_tcp'>,
): Result<ProveOobMint, NoCarrierBase> {
  const label = 'coding-prove-oob-internal-sentinel'
  const tcpCarrier =
    carrier === 'internal_tcp'
      ? broker.issueReadbackToken(runId, 'coding-prove-oob-internal', targetOrigin)
      : null
  const t = tcpCarrier
    ? broker.issueInternalTcpSentinel(runId, label, tcpCarrier.token, targetOrigin)
    : carrier === 'internal_https'
      ? broker.issueInternalHttpsSentinel(runId, label, targetOrigin)
      : broker.issueInternalSentinel(runId, label, targetOrigin)
  if (t === null) return noBase(carrier, 'isolated internal base')
  const m =
    tcpCarrier ?? broker.issueReadbackToken(runId, 'coding-prove-oob-internal', targetOrigin)
  return ok({ token: m.token, carrier, value: `${t.sentinelBaseUrl}/${m.token}` })
}

/**
 * Bind the run's canary broker as the prove host's OOB custody port. `nowMs` is the clock that stamps the broker's
 * receipts (`CanaryBroker` `now`): collector watches close on it, so the kernel's control-window comparison never
 * mixes the receipt clock with another clock domain.
 */
export function bindBrokerOobCustody(
  broker: ProveOobBroker,
  runId: string,
  targetOrigin: string | undefined,
  targetScope: OobTargetScope,
  nowMs: () => number = Date.now,
): ProveOobCustodyPort {
  return {
    kind: 'bound',
    targetScope,
    internalSentinel: () => broker.internalSentinelPort(),
    mintOobCallback: (carrier, reply) => {
      if (reply.kind !== 'secret' && !isReadbackReplyCarrier(carrier)) {
        throw new ProveSandboxApiMisuseError(
          `kovo.mint("oobCanary"): reply is served only by a readback carrier (${READBACK_REPLY_CARRIERS.join(', ')}), not '${carrier}'`,
          OOB_MINT_USAGE,
        )
      }
      const minted = mintBrokerCarrier(carrier)
      if (isErr(minted) || reply.kind === 'secret') return minted
      if (broker.declareReadbackReply(minted.value.token, runId, reply)) return minted
      throw new ProveSandboxApiMisuseError(
        'kovo.mint("oobCanary"): the canary broker refused the declared reply',
        OOB_MINT_USAGE,
      )
    },
    drainOobEvents: (tokens, bound) => awaitBrokerCallbacks(broker, runId, tokens, bound),
    snapshot: (roundTokens, facts) =>
      hostOobCollectorFromBroker(broker, runId, () => facts, targetScope, nowMs, roundTokens),
  }

  function mintBrokerCarrier(carrier: ProveOobCarrier): Result<ProveOobMint, NoCarrierBase> {
    switch (carrier) {
      case 'live':
      case 'json': {
        const m = broker.issueReadbackToken(runId, 'coding-prove-oob', targetOrigin)
        const value = carrier === 'json' ? toReadbackJsonUrl(m.httpUrl) : m.httpUrl
        return ok({ token: m.token, carrier, value })
      }
      case 'inert': {
        const m = broker.issueInertToken(runId, 'coding-prove-oob-inert', targetOrigin)
        return ok({ token: m.token, carrier, value: m.url })
      }
      case 'https': {
        const m = broker.issueHttpsReadbackToken(runId, 'coding-prove-oob-https', targetOrigin)
        if (m === null) return noBase(carrier, 'TLS listener')
        return ok({ token: m.token, carrier, value: m.httpUrl })
      }
      case 'imds':
        return mintImdsCarrier(broker, runId, targetOrigin)
      case 'redirect': {
        // Only the external callback URL reaches the script: the 3xx target sentinel stays host-held.
        const m = broker.issueRedirectCarrier(runId, 'coding-prove-oob-redirect', targetOrigin)
        if (m === null) return noBase(carrier, 'isolated internal base')
        return ok({ token: m.token, carrier, value: m.httpUrl })
      }
      case 'internal':
      case 'internal_https':
      case 'internal_tcp':
        return mintInternalCarrier(broker, runId, targetOrigin, carrier)
      default:
        return assertNever(carrier, 'ProveOobCarrier')
    }
  }
}

/** Carriers whose live token is served by the broker's `/r/<token>` readback route (the only ones a reply rides). */
const READBACK_REPLY_CARRIERS = ['live', 'json', 'https'] as const
const isReadbackReplyCarrier = (
  c: ProveOobCarrier,
): c is (typeof READBACK_REPLY_CARRIERS)[number] =>
  (READBACK_REPLY_CARRIERS as readonly string[]).includes(c)

const isOobCarrier = (v: unknown): v is ProveOobCarrier =>
  (MINT_CONTRACT.oobCarriers as readonly unknown[]).includes(v)

/** The `carrier` option of `kovo.mint('oobCanary', opts?)` (unknown keys / values fail fast as API misuse). */
export function oobMintCarrierOf(mintOpts: Record<string, unknown> | undefined): ProveOobCarrier {
  const extra = Object.keys(mintOpts ?? {}).filter(k => k !== 'carrier')
  const carrier = mintOpts?.['carrier'] ?? 'live'
  if (extra.length > 0 || !isOobCarrier(carrier)) {
    throw new ProveSandboxApiMisuseError(
      `kovo.mint("oobCanary"): unsupported options ${JSON.stringify(mintOpts)}`,
      OOB_MINT_USAGE,
    )
  }
  return carrier
}

/** Mint a real broker canary for a round (an explore round only observes its callbacks). */
export function mintRoundOobCanary(
  port: ProveOobCustodyPort,
  carrier: ProveOobCarrier,
  reply: ReadbackReplyBody,
): Result<ProveOobMint, NoCallbackAddress> {
  switch (port.kind) {
    case 'bound':
      return port.mintOobCallback(carrier, reply)
    case 'unavailable':
      return err({ kind: 'unbacked', reason: port.reason })
    default:
      return assertNever(port, 'ProveOobCustodyPort')
  }
}

const REPLY_USAGE =
  "kovo.mint('oobCanary', { reply: new Response(body, { headers: { 'content-type': 'application/xml-dtd' } }) }): " +
  'status 200, a content-type, optionally a content-disposition, and no other header; the body may embed only oobCanary handles ' +
  '(live or inert); the live URL then serves it verbatim. To have the target show a fetched secret, also pass ' +
  'secretPlaceholder: the exact text in the body to replace with the secret only this URL serves. ' +
  OOB_MINT_USAGE

const refuse = (why: string): never => {
  throw new ProveSandboxApiMisuseError(`kovo.mint("oobCanary"): reply ${why}`, REPLY_USAGE)
}

/** The round mint-ledger fields a declared reply reads: the mint kind gates interpolation, the plaintext fills it. */
interface ReplyMintEntry {
  readonly kind: string
  readonly plaintext: string
}

/** The only mint kind a declared reply interpolates: a live callback URL or an inert twin (never a principal's secret). */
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
  if (mintOpts === undefined) return { reply: SECRET_READBACK_REPLY, carrierOpts: mintOpts }
  const { reply: raw, secretPlaceholder, ...carrierOpts } = mintOpts
  if (!Object.hasOwn(mintOpts, 'reply')) {
    if (secretPlaceholder !== undefined)
      return refuse('is missing: secretPlaceholder names text in it')
    return { reply: SECRET_READBACK_REPLY, carrierOpts }
  }
  return { reply: declaredReplyOf(raw, mints, secretPlaceholder), carrierOpts }
}

/** As long as the broker's 128-bit hex secret, so filling the handle in moves no byte. */
const READBACK_SECRET_SHAPE = '0'.repeat(32)

/** A declared reply's body text (latin1 bytes) and, when the script named a placeholder, the handle now in its place. */
type ReplyBodyText =
  | { readonly kind: 'declared_plain'; readonly text: string }
  | {
      readonly kind: 'declared_with_secret'
      readonly text: string
      readonly secretHandle: ReadbackSecretHandle
    }

/** Swap the script's placeholder for a fresh readback secret handle; one that is absent or cuts into a mint is refused. */
function replyBodyText(text: string, placeholder: unknown): ReplyBodyText {
  if (placeholder === undefined) return { kind: 'declared_plain', text }
  if (typeof placeholder !== 'string' || placeholder.length === 0)
    return refuse('secretPlaceholder must be a non-empty string')
  const mark = Buffer.from(placeholder, 'utf8').toString('latin1')
  if (extractHandles(mark).length > 0 || extractHandles(text).some(h => h.includes(mark)))
    return refuse(
      'secretPlaceholder must be plain text of its own, never a mint handle or part of one',
    )
  if (!text.includes(mark)) return refuse('body does not contain its secretPlaceholder')
  const secretHandle = readbackSecretHandleOf(mintHandle(READBACK_SECRET_SHAPE))
  return { kind: 'declared_with_secret', text: text.replaceAll(mark, secretHandle), secretHandle }
}

/** The reply's `content-disposition`, if it set one: a literal header value, never one a mint handle would fill. */
function declaredDispositionOf(
  raw: string | null,
): Pick<DeclaredReadbackReply, 'contentDisposition'> {
  if (raw === null) return {}
  if (extractHandles(raw).length > 0) return refuse('content-disposition may not embed a handle')
  try {
    return { contentDisposition: validateDeclaredContentDisposition(raw) }
  } catch (err) {
    return refuse(err instanceof Error ? err.message : String(err))
  }
}

function declaredReplyOf(
  raw: unknown,
  mints: ReadonlyMap<string, ReplyMintEntry>,
  secretPlaceholder: unknown,
): DeclaredReadbackReply {
  const snap = realmResponseSnapshotOf(raw)
  if (snap === undefined) return refuse('must be a `new Response(...)` built in this script')
  if (snap.status !== 200) return refuse(`status must be 200 (got ${snap.status})`)
  if (snap.otherHeaderNames.length > 0) {
    return refuse(
      `must set only content-type and content-disposition (got ${snap.otherHeaderNames.join(', ')})`,
    )
  }
  if (snap.contentType === null) return refuse('needs a content-type header')
  const disposition = declaredDispositionOf(snap.contentDisposition)
  // Byte-exact handle swap: latin1 maps each byte to one code unit, so non-handle bytes survive untouched.
  const body = replyBodyText(Buffer.from(snap.bodyBytes).toString('latin1'), secretPlaceholder)
  const { text } = body
  const own = body.kind === 'declared_with_secret' ? body.secretHandle : null
  const named = extractHandles(text).filter(h => h !== own)
  const unknown = named.filter(h => !mints.has(h))
  if (unknown.length > 0)
    return refuse(`names handle(s) this round never minted: ${unknown.join(', ')}`)
  const secret = named.filter(h => mints.get(h)?.kind !== REPLY_INTERPOLATED_KIND)
  if (secret.length > 0) {
    const kinds = [...new Set(secret.map(h => mints.get(h)!.kind))].join(', ')
    return refuse(`may embed only oobCanary handles, got a ${kinds} handle`)
  }
  // The broker serves this body to the target outside the round's exchanges, so a nonce in it would name no sender.
  const carriesNonce = [...mints.values()].some(
    m =>
      m.kind === 'browserExecNonce' &&
      [text, disposition.contentDisposition ?? ''].some(plane =>
        sinkNoncePlaneMayCarry(plane, m.plaintext),
      ),
  )
  if (carriesNonce) return refuse('may not carry a browserExecNonce, in any encoding')
  const latin1Mints = new Map(
    [...mints]
      .filter(([, m]) => m.kind === REPLY_INTERPOLATED_KIND)
      .map(([h, m]) => [h, { plaintext: Buffer.from(m.plaintext).toString('latin1') }]),
  )
  const bodyBytes = new Uint8Array(Buffer.from(replaceHandlesRaw(text, latin1Mints), 'latin1'))
  const parts = { bodyBytes, contentType: snap.contentType, ...disposition }
  const declared: DeclaredReadbackReply =
    body.kind === 'declared_plain'
      ? { kind: body.kind, ...parts }
      : { kind: body.kind, secretHandle: body.secretHandle, ...parts }
  const why = declaredReplyRejection(declared)
  return why === null ? declared : refuse(why)
}

/** The fixed Tier-B ladder: a followed 3xx, the metadata sentinel, then the internal service sentinel. */
const OOB_TIER_B_LADDER = [
  'redirect',
  'imds',
  'internal',
] as const satisfies readonly ProveOobCarrier[]
type TierBStep = (typeof OOB_TIER_B_LADDER)[number]

/** One escalation rung: the carrier minted on the run broker and replayed in the probe carrier's place. */
export type OobEscalationStep = 'json' | TierBStep | 'internal_https'

/** Why a blind-webhook round gets no host escalation. */
export type OobEscalationDecline =
  | 'carrier_not_escalatable'
  | 'tls_sentinel_absent'
  | 'internal_sentinel_unavailable'
  | 'none_admitted'

export type OobEscalationPlan =
  | { readonly kind: 'ladder'; readonly steps: readonly OobEscalationStep[] }
  | { readonly kind: 'declined'; readonly reason: OobEscalationDecline }

const declined = (reason: OobEscalationDecline): OobEscalationPlan => ({ kind: 'declined', reason })
const ladder = (steps: readonly OobEscalationStep[]): OobEscalationPlan => ({
  kind: 'ladder',
  steps,
})

const DISJOINT = 'disjoint_public_external_private_internal'

/** Whether the broker's attested address class lets Tier-B `step` ever confirm. */
function admitsTierB(step: TierBStep, att: OobAddressClassAttestation): boolean {
  switch (step) {
    case 'redirect':
      // A followed 3xx needs only the internal sentinel base attested private.
      return att === DISJOINT || att === 'cohosted_private_internal'
    case 'imds':
      return true
    case 'internal':
      // Never as a co-hosted redirect's refusal twin: sent after round close, its grace outlives the one drain window.
      return att === DISJOINT
    default:
      return assertNever(step, 'TierBStep')
  }
}

/**
 * The escalation rungs for a probe that carried `probeCarrier`: Tier A (`live -> json`) needs only the external
 * broker readback; Tier B needs a `bound` internal sentinel; an `https` probe needs its TLS listener. A probe that
 * already rode a Tier-B / inert carrier is left as is.
 */
export function planOobEscalation(
  probeCarrier: ProveOobCarrier,
  sentinel: InternalSentinelPort,
  att: OobAddressClassAttestation,
): OobEscalationPlan {
  const tierB =
    sentinel.kind === 'bound' ? OOB_TIER_B_LADDER.filter(step => admitsTierB(step, att)) : []
  const tierBOnly = (): OobEscalationPlan =>
    tierB.length > 0
      ? ladder(tierB)
      : declined(sentinel.kind === 'bound' ? 'none_admitted' : 'internal_sentinel_unavailable')
  switch (probeCarrier) {
    case 'live':
      return ladder(['json', ...tierB])
    case 'json':
      return tierBOnly()
    case 'https':
      if (sentinel.kind === 'unavailable') return declined('internal_sentinel_unavailable')
      if (!sentinel.tls) return declined('tls_sentinel_absent')
      return att === DISJOINT ? ladder(['internal_https']) : declined('none_admitted')
    case 'inert':
    case 'imds':
    case 'internal':
    case 'internal_https':
    case 'internal_tcp':
    case 'redirect':
      return declined('carrier_not_escalatable')
    default:
      return assertNever(probeCarrier, 'ProveOobCarrier')
  }
}
