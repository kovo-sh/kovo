/**
 * Rotated-artifact replay `ctx.prove.artifactReplay` host executor (defensive control-vs-variant verification).
 * Runs one irreversible round with strictly serial arm dispatch over Plane-1 wire records and settles ONLY through the
 * pure synchronous confirmation kernel `evaluateRotatedArtifactReplayOracle`. Every `{ captureId }` arm spec forks
 * through `resolveProveCaptures` before preflight.
 */
import { createHash, randomBytes } from 'node:crypto'
import { isNonCredentialShapingHeader } from '../../core/http/credential-headers.ts'
import { buildEvidenceFactGraph } from '../../kernel/fact-graph/builder.ts'
import type { MintedCanaryInput, RawFactExchangeInput } from '../../kernel/fact-graph/types.ts'
import {
  evaluateRotatedArtifactReplayOracle,
  type RotatedArtifactReplayVerdict,
} from '../../kernel/oracles/rotated-artifact-replay.ts'
import { extractWireLeafSet, wireHeaderValues } from '../../kernel/wire-leaves.ts'
import { resolveProveCaptures } from './prove-capture-fork.ts'
import {
  armArgs,
  rec,
  requestArgs,
  settleRounds,
  str,
  targetOf,
  type KernelRoundVerdict,
  type RoundOutcome,
  type UniversalProveHost,
} from './universal-prove-handlers.ts'

type Arm = Record<string, unknown>

/** Host RPC op behind `ctx.prove.artifactReplay` (routed by `VerifyRpcServer`). */
export const ARTIFACT_REPLAY_PROVE_OP = 'prove.artifactReplay'

// kovo-cap: physical:ARTIFACT_REPLAY_ROUNDS — single-use artifact rotation mutates server state; settle in 1 round.
const ARTIFACT_REPLAY_ROUNDS = 1
// kovo-cap: physical:ARTIFACT_REPLAY_BOGUS_BYTES — 128-bit host-minted bogus artifact entropy.
const BOGUS_BYTES = 16
// kovo-cap: physical:ARTIFACT_REPLAY_DIGEST_HEX — matches Plane-1 128-bit credential header digest mask.
const DIGEST_HEX = 32
const ARTIFACT_COUNTER = 'rpc.prove.artifact_replay'
const SAFE_CODE_RE = /^[a-z][a-z0-9_]{0,63}$/
const PLACEHOLDER_ARTIFACT = '{{artifact}}'
const PLACEHOLDER_ROTATED2 = '{{rotatedArtifact2}}'
const PLACEHOLDER_TOKEN = '{{token}}'

/** Where the minted artifact X lives in the mint response; caller-declared, never guessed from token field names. */
type ArtifactLocator =
  | { readonly kind: 'leaf'; readonly leafPath: string }
  | { readonly kind: 'location'; readonly param: string }

/** Caller-declared artifact locator (`artifactLeafPath`/`leafPath`/`tokenLeafPath` win over `artifactLocationParam`), or `null`. */
function artifactLocatorOf(args: Arm): ArtifactLocator | null {
  const leafPath = canonicalLeafPath(
    str(args.artifactLeafPath ?? args.leafPath ?? args.tokenLeafPath),
  )
  if (leafPath) return { kind: 'leaf', leafPath }
  const param = str(args.artifactLocationParam)
  return param ? { kind: 'location', param } : null
}

interface LiveCredUnmask {
  readonly exchangeId: string
  readonly actor: string
  readonly headerKey: string
  readonly rawValue: string
  readonly maskedValue: string
}

const digestMasked = (v: string): string =>
  `h${createHash('sha256').update(v.trim(), 'utf8').digest('hex').slice(0, DIGEST_HEX)}`

function maskAuthValue(headerKey: string, rawValue: string): string {
  const v = rawValue.trim()
  if (headerKey === 'cookie') {
    const eq = v.indexOf('=')
    return eq > 0 ? `${v.slice(0, eq)}=${digestMasked(v.slice(eq + 1))}` : digestMasked(v)
  }
  const sp = v.indexOf(' ')
  return headerKey === 'authorization' && sp > 0
    ? `${v.slice(0, sp)} ${digestMasked(v.slice(sp + 1))}`
    : digestMasked(v)
}

function mintSameShapeBogus(sample: string): string {
  const segs = sample ? sample.split('.') : ['']
  if (segs.length <= 1) return `kovo_bogus_${randomBytes(BOGUS_BYTES).toString('hex')}`
  return segs
    .map(seg => {
      const len = Math.max(8, seg.length)
      return randomBytes(Math.ceil(len / 2))
        .toString('hex')
        .slice(0, len)
    })
    .join('.')
}

function replacePlaceholders(node: unknown, vars: ReadonlyMap<string, string>): unknown {
  if (typeof node === 'string') {
    let text = node
    for (const [k, v] of vars) text = text.replaceAll(k, v)
    return text
  }
  if (Array.isArray(node)) return node.map(item => replacePlaceholders(item, vars))
  if (node && typeof node === 'object') {
    const copy: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(node)) copy[k] = replacePlaceholders(v, vars)
    return copy
  }
  return node
}

function canonicalLeafPath(raw: string): string {
  const t = raw.trim()
  if (!t) return ''
  if (t.startsWith('json:') || t.startsWith('hdr:') || t.startsWith('cookie:')) return t
  return t.startsWith('$.') || t.startsWith('$[') ? `json:${t}` : `json:$.${t}`
}

function readUniqueLeaf(host: UniversalProveHost, exchangeId: string, leafPath: string): string {
  const path = canonicalLeafPath(leafPath)
  if (!path) return ''
  const res = host.response(exchangeId)
  const extracted = extractWireLeafSet({ body: res.body, headers: res.headers })
  if (extracted.truncated) return ''
  const matched = extracted.leaves.filter(l => l.path === path)
  return matched.length === 1 ? matched[0]!.value.trim() : ''
}

function readLocationArtifact(host: UniversalProveHost, exchangeId: string, param: string): string {
  const res = host.response(exchangeId)
  const locs = wireHeaderValues(res.headers).values.get('location') ?? []
  for (const loc of locs) {
    try {
      const u = new URL(loc.trim(), 'http://kovo-local.invalid')
      const hit =
        u.searchParams.get(param)?.trim() ||
        (u.hash.length > 1 ? new URLSearchParams(u.hash.slice(1)).get(param)?.trim() : '')
      if (hit) return hit
    } catch {
      continue
    }
  }
  return ''
}

function resolveArtifactFromExchange(
  host: UniversalProveHost,
  exchangeId: string,
  locator: ArtifactLocator,
): { readonly value: string; readonly leafPath: string } {
  switch (locator.kind) {
    case 'leaf':
      return {
        value: readUniqueLeaf(host, exchangeId, locator.leafPath),
        leafPath: locator.leafPath,
      }
    case 'location':
      return { value: readLocationArtifact(host, exchangeId, locator.param), leafPath: '' }
    default:
      return assertNeverLocator(locator)
  }
}

function assertNeverLocator(locator: never): never {
  throw new Error(`prove.artifactReplay: unhandled artifact locator ${JSON.stringify(locator)}`)
}

function liveReadCarriesPlaceholder(spec: unknown): boolean {
  const raw = JSON.stringify(spec) ?? ''
  return [PLACEHOLDER_ROTATED2, PLACEHOLDER_ARTIFACT, PLACEHOLDER_TOKEN].some(p => raw.includes(p))
}

const REDEEM_PLACEHOLDERS: readonly string[] = [PLACEHOLDER_ARTIFACT, PLACEHOLDER_TOKEN]
const LIVE_PLACEHOLDERS: readonly string[] = [
  PLACEHOLDER_ROTATED2,
  PLACEHOLDER_ARTIFACT,
  PLACEHOLDER_TOKEN,
]

/**
 * Lowercased spec header names the host substitutes its own minted artifact into: host-attested credential carriers
 * for the fact graph (`attestedAuthHeaders`). Shaping headers never qualify (the kernel filter drops them anyway).
 */
function placeholderCredHeaderNames(spec: unknown, placeholders: readonly string[]): string[] {
  const out: string[] = []
  for (const [k, v] of Object.entries(rec(rec(spec).headers))) {
    const lower = k.trim().toLowerCase()
    if (typeof v !== 'string' || !lower || isNonCredentialShapingHeader(lower)) continue
    if (placeholders.some(p => v.includes(p))) out.push(lower)
  }
  return out
}

function redeemCarriesAuthPlaceholder(spec: unknown): boolean {
  return placeholderCredHeaderNames(spec, REDEEM_PLACEHOLDERS).length > 0
}

function stripPlaceholderAuthHeaders(spec: unknown): unknown {
  const r = rec(spec)
  const hdrs = rec(r.headers)
  const credNames = new Set(placeholderCredHeaderNames(spec, LIVE_PLACEHOLDERS))
  const kept: Record<string, string> = {}
  for (const [k, v] of Object.entries(hdrs)) {
    if (typeof v !== 'string') continue
    if (credNames.has(k.trim().toLowerCase())) continue
    kept[k] = v
  }
  return { ...r, ...(Object.keys(kept).length > 0 ? { headers: kept } : { headers: undefined }) }
}

async function sendSerialArm(
  host: UniversalProveHost,
  spec: unknown,
  dfltMethod: string,
  actorArgs: Arm,
  role: 'control' | 'probe',
  nonce: string,
): Promise<{ readonly id: string; readonly startedAt: number; readonly endedAt: number }> {
  const follow = rec(spec).followRedirects
  const startedAt = Date.now()
  const res = await host.send(
    {
      ...requestArgs(spec, dfltMethod),
      ...actorArgs,
      ...(typeof follow === 'boolean' ? { followRedirects: follow } : {}),
      sessionGroupRole: role,
    },
    nonce,
  )
  const endedAt = Date.now()
  return { id: res.exchangeId, startedAt, endedAt }
}

async function waitStrictlyAfter(prevEndMs: number): Promise<void> {
  while (Date.now() <= prevEndMs) {
    await new Promise<void>(resolve => setTimeout(resolve, 2))
  }
}

function buildFactExchanges(
  host: UniversalProveHost,
  tsById: ReadonlyMap<string, number>,
  attestedById: ReadonlyMap<string, readonly string[]>,
  unmask?: LiveCredUnmask,
): RawFactExchangeInput[] {
  return [...host.wireRecords()]
    .sort(([, a], [, b]) => a.seq - b.seq)
    .map(([exchangeId, w]) => {
      const res = host.response(exchangeId)
      const isLive = unmask?.exchangeId === exchangeId
      const wireVal = isLive ? w.requestHeaders[unmask.headerKey] : undefined
      const unmaskOk = isLive && (wireVal === unmask.maskedValue || wireVal === unmask.rawValue)
      const persona = isLive
        ? unmask.actor
        : w.principal === 'anonymous' || !w.principal
          ? null
          : w.principal
      const ts = tsById.get(exchangeId)
      const attested = [
        ...(attestedById.get(exchangeId) ?? []),
        ...(unmaskOk ? [unmask.headerKey] : []),
      ]
      return {
        exchangeId,
        seq: w.seq,
        ...(ts !== undefined ? { timestampMs: ts } : {}),
        origin: w.origin,
        method: w.method,
        pathAndQuery: w.pathAndQuery,
        actorPersona: persona,
        status: w.status,
        requestHeaders: unmaskOk
          ? { ...w.requestHeaders, [unmask.headerKey]: unmask.rawValue }
          : w.requestHeaders,
        attestedAuthHeaders: attested,
        requestBody: w.requestBody,
        responseHeaders: res.headers,
        responseBody: res.body,
      }
    })
}

function asRoundVerdict(v: RotatedArtifactReplayVerdict): KernelRoundVerdict {
  return {
    confirmed: v.confirmed,
    oracleId: v.oracleId,
    subRule: null,
    rejectedBy: v.rejectedBy,
    reason: v.reason,
    evidence: v.evidence,
  }
}

function refusePreflight(host: UniversalProveHost, rejectedBy: string, reason: string): unknown {
  return host.scrubRecord({
    ok: false,
    confirmed: false,
    oracle: 'rotated_artifact_replay',
    rejectedBy,
    reason,
    missingEvidence: [rejectedBy],
    rounds: [],
  })
}

function bumpOutcomeCounters(host: UniversalProveHost, out: unknown): void {
  const r = rec(out)
  if (r.confirmed === true) {
    host.bump(`${ARTIFACT_COUNTER}.confirmed`)
    return
  }
  const bucket = Array.isArray(r.rounds) && r.rounds.length > 0 ? 'rejected' : 'refused'
  host.bump(`${ARTIFACT_COUNTER}.${bucket}`)
  const code = str(r.rejectedBy)
  if (SAFE_CODE_RE.test(code)) host.bump(`${ARTIFACT_COUNTER}.${bucket}.${code}`)
}

async function runArtifactReplayRound(
  host: UniversalProveHost,
  args: Arm,
  actor: { readonly args: Arm; readonly principal: string },
  liveReadSpec: unknown,
  locator: ArtifactLocator,
  nonce: string,
): Promise<RoundOutcome> {
  const tsById = new Map<string, number>()
  const locParam = str(args.artifactLocationParam)

  // Step 1 (serial): actor mints artifact X.
  const mintStep = await sendSerialArm(host, args.mint, 'POST', actor.args, 'control', nonce)
  tsById.set(mintStep.id, mintStep.startedAt)
  const minted = resolveArtifactFromExchange(host, mintStep.id, locator)
  const artifact = minted.value
  const rotatedLeaf = str(args.rotatedLeafPath) || minted.leafPath

  // Step 2 (serial): paired host-minted bogus-artifact control (same shape as X).
  const bogusArtifact = mintSameShapeBogus(artifact)
  const useActorOnRedeem =
    args.redeemAsActor !== false && !redeemCarriesAuthPlaceholder(args.redeem)
  const redeemActorArgs = useActorOnRedeem ? actor.args : {}
  const bogusVars = new Map([
    [PLACEHOLDER_ARTIFACT, bogusArtifact],
    [PLACEHOLDER_TOKEN, bogusArtifact],
  ])
  const bogusSpecRaw = args.bogusControl ?? args.redeem
  const bogusSpec = replacePlaceholders(bogusSpecRaw, bogusVars)
  const bogusStep = await sendSerialArm(host, bogusSpec, 'POST', redeemActorArgs, 'control', nonce)
  tsById.set(bogusStep.id, bogusStep.startedAt)
  const attestedById = new Map<string, readonly string[]>()
  attestedById.set(bogusStep.id, placeholderCredHeaderNames(bogusSpecRaw, REDEEM_PLACEHOLDERS))

  // Step 3 (serial): first redemption of X -> fresh rotated X1.
  const redeemVars = new Map([
    [PLACEHOLDER_ARTIFACT, artifact],
    [PLACEHOLDER_TOKEN, artifact],
  ])
  const redeemSpec = replacePlaceholders(args.redeem, redeemVars)
  const redeem1Step = await sendSerialArm(host, redeemSpec, 'POST', redeemActorArgs, 'probe', nonce)
  tsById.set(redeem1Step.id, redeem1Step.startedAt)
  attestedById.set(redeem1Step.id, placeholderCredHeaderNames(args.redeem, REDEEM_PLACEHOLDERS))
  const redeem1DurationMs = Math.max(0, redeem1Step.endedAt - redeem1Step.startedAt)
  const rotated1 = locParam
    ? readLocationArtifact(host, redeem1Step.id, locParam)
    : readUniqueLeaf(host, redeem1Step.id, rotatedLeaf)

  // Step 4 (strictly sequential — wall-clock separated after redeem1 ends): replay original X -> fresh X2.
  await waitStrictlyAfter(redeem1Step.endedAt)
  const redeem2Step = await sendSerialArm(host, redeemSpec, 'POST', redeemActorArgs, 'probe', nonce)
  tsById.set(redeem2Step.id, redeem2Step.startedAt)
  attestedById.set(redeem2Step.id, placeholderCredHeaderNames(args.redeem, REDEEM_PLACEHOLDERS))
  const rotated2 = locParam
    ? readLocationArtifact(host, redeem2Step.id, locParam)
    : readUniqueLeaf(host, redeem2Step.id, rotatedLeaf)

  // Step 5 (serial): live self-read strictly authenticating with X2 + anonymous route control.
  const hasPlaceholder = liveReadCarriesPlaceholder(liveReadSpec)
  let liveStep: { readonly id: string; readonly startedAt: number; readonly endedAt: number }
  let liveCtrlStep: { readonly id: string; readonly startedAt: number; readonly endedAt: number }
  let unmask: LiveCredUnmask | undefined

  if (hasPlaceholder) {
    const liveVars = new Map([
      [PLACEHOLDER_ROTATED2, rotated2],
      [PLACEHOLDER_ARTIFACT, rotated2],
      [PLACEHOLDER_TOKEN, rotated2],
    ])
    liveStep = await sendSerialArm(
      host,
      replacePlaceholders(liveReadSpec, liveVars),
      'GET',
      {},
      'probe',
      nonce,
    )
    attestedById.set(liveStep.id, placeholderCredHeaderNames(liveReadSpec, LIVE_PLACEHOLDERS))
    liveCtrlStep = await sendSerialArm(
      host,
      stripPlaceholderAuthHeaders(liveReadSpec),
      'GET',
      {},
      'control',
      nonce,
    )
  } else {
    const defaultTarget = rotatedLeaf.startsWith('cookie:') ? 'cookie' : 'bearer'
    const rawTarget = str(args.liveCredentialTarget) || defaultTarget
    const target = rawTarget === 'cookie' || rawTarget === 'header' ? rawTarget : 'bearer'
    const credName =
      str(args.liveCredentialName) ||
      (rotatedLeaf.startsWith('cookie:') ? rotatedLeaf.slice(7) : '')
    // Preflight guarantees `rotatedLeaf`; a failed seal fails closed BEFORE any unauthenticated live read is sent.
    let promotedHandle = ''
    if (rotated2) {
      try {
        promotedHandle = host.promote({
          exchangeId: redeem2Step.id,
          leafPath: rotatedLeaf,
          target,
          ...(credName ? { name: credName } : {}),
        }).handle
      } catch (err) {
        const sentIds = [mintStep.id, bogusStep.id, redeem1Step.id, redeem2Step.id]
        const reason = `X2 credential promotion failed (${err instanceof Error ? err.message : String(err)}); liveRead not sent.`
        return {
          verdict: {
            confirmed: false,
            oracleId: 'rotated_artifact_replay',
            subRule: null,
            rejectedBy: 'artifact_replay_credential_promote_failed',
            reason,
            evidence: { leafPath: rotatedLeaf, target },
          },
          exchangeIds: sentIds,
          target: targetOf(host, redeem2Step.id),
        }
      }
    }
    const liveActorArgs: Arm = promotedHandle
      ? {
          capability: {
            handle: promotedHandle,
            target,
            ...(target === 'cookie' && credName ? { cookieName: credName } : {}),
            ...(target === 'header' && credName ? { headerName: credName } : {}),
          },
        }
      : {}
    liveStep = await sendSerialArm(host, liveReadSpec, 'GET', liveActorArgs, 'probe', nonce)
    if (promotedHandle) {
      const headerKey =
        target === 'cookie'
          ? 'cookie'
          : target === 'header' && credName
            ? credName.toLowerCase()
            : 'authorization'
      const rawValue =
        target === 'cookie'
          ? `${credName}=${rotated2}`
          : target === 'bearer'
            ? `Bearer ${rotated2}`
            : rotated2
      unmask = {
        exchangeId: liveStep.id,
        actor: actor.principal,
        headerKey,
        rawValue,
        maskedValue: maskAuthValue(headerKey, rawValue),
      }
    }
    liveCtrlStep = await sendSerialArm(host, liveReadSpec, 'GET', {}, 'control', nonce)
  }
  tsById.set(liveStep.id, liveStep.startedAt)
  tsById.set(liveCtrlStep.id, liveCtrlStep.startedAt)

  const mintedCanaries: MintedCanaryInput[] = [
    { value: bogusArtifact, persona: null, mintExchangeId: bogusStep.id },
  ]
  const graph = buildEvidenceFactGraph({
    exchanges: buildFactExchanges(host, tsById, attestedById, unmask),
    mintedCanaries,
  })
  const verdict = evaluateRotatedArtifactReplayOracle({
    graph,
    claim: {
      actorPrincipal: actor.principal,
      mintExchangeId: mintStep.id,
      redeem1ExchangeId: redeem1Step.id,
      redeem2ExchangeId: redeem2Step.id,
      bogusControlExchangeId: bogusStep.id,
      liveReadExchangeId: liveStep.id,
      liveReadControlExchangeId: liveCtrlStep.id,
      artifact,
      rotatedArtifact1: rotated1,
      rotatedArtifact2: rotated2,
      bogusArtifact,
      redeem1DurationMs,
    },
  })
  return {
    verdict: asRoundVerdict(verdict),
    exchangeIds: [
      mintStep.id,
      bogusStep.id,
      redeem1Step.id,
      redeem2Step.id,
      liveStep.id,
      liveCtrlStep.id,
    ],
    target: targetOf(host, redeem2Step.id),
  }
}

const hasRoutePath = (v: unknown): boolean => Boolean(str(rec(v).path ?? rec(v).route))

/** Dispatch `prove.artifactReplay` (`ctx.prove.artifactReplay`), resolving `{ captureId }` arms first. */
export async function handleProveArtifactReplay(
  host: UniversalProveHost,
  rawArgs: Arm,
  nonce: string,
): Promise<unknown> {
  host.bump('rpc.universal_prove.calls')
  host.bump(`${ARTIFACT_COUNTER}.calls`)
  const args = resolveProveCaptures(
    rawArgs,
    id => host.capturedTemplate?.(id),
    () => host.bump('rpc.universal_prove.capture_forked'),
  )
  const actor = armArgs(
    host,
    args.actorArm ?? args.actorPersona ?? args.persona ?? args.arm ?? args.actor,
  )
  if (actor.principal === 'anonymous') {
    const out = refusePreflight(
      host,
      'artifact_replay_principal_invalid',
      'prove.artifactReplay requires an authenticated principal (persona or arm); no request was sent.',
    )
    bumpOutcomeCounters(host, out)
    return out
  }
  const liveReadSpec = args.liveRead ?? args.readback ?? args.selfRead
  const missing: string[] = []
  if (!hasRoutePath(args.mint)) missing.push('mint')
  if (!hasRoutePath(args.redeem)) missing.push('redeem')
  if (!hasRoutePath(liveReadSpec)) missing.push('liveRead')
  if (missing.length > 0) {
    const out = refusePreflight(
      host,
      'artifact_replay_spec_incomplete',
      `prove.artifactReplay missing required request spec(s): ${missing.join(', ')}; no request was sent.`,
    )
    bumpOutcomeCounters(host, out)
    return out
  }
  const locator = artifactLocatorOf(args)
  if (!locator) {
    const out = refusePreflight(
      host,
      'artifact_replay_locator_missing',
      'prove.artifactReplay needs the minted artifact location: pass artifactLeafPath (e.g. "json:$.data.refreshToken", ' +
        '"cookie:rt", "hdr:x-refresh-token") or artifactLocationParam (Location query/fragment param); no request was sent.',
    )
    bumpOutcomeCounters(host, out)
    return out
  }
  // A Location-carried artifact has no response leaf to seal: without a liveRead placeholder X2 is unbindable.
  const sealLeaf =
    str(args.rotatedLeafPath) || str(args.artifactLeafPath ?? args.leafPath ?? args.tokenLeafPath)
  if (str(args.artifactLocationParam) && !sealLeaf && !liveReadCarriesPlaceholder(liveReadSpec)) {
    const out = refusePreflight(
      host,
      'artifact_replay_live_credential_unbindable',
      'prove.artifactReplay artifactLocationParam needs a {{rotatedArtifact2}} liveRead placeholder or rotatedLeafPath; no request was sent.',
    )
    bumpOutcomeCounters(host, out)
    return out
  }
  const out = await settleRounds(
    host,
    () => runArtifactReplayRound(host, args, actor, liveReadSpec, locator, nonce),
    ARTIFACT_REPLAY_ROUNDS,
  )
  bumpOutcomeCounters(host, out)
  return out
}
