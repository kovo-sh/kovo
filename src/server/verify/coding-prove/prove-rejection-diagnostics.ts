/**
 * Structured rejection diagnostics for `CodingProveHost` proof scripts (`layer: verify`).
 *
 * Pure formatters over the host-recorded round exchanges of a rejected `--prove` run, so the author can fix the
 * script in one turn instead of re-running blind:
 *   - `trace`: one compact line per exchange (`#1 persona [role] METHOD path -> status type | sent:[keys] seen:[keys]`)
 *     carrying JSON / query KEYS and statuses only, never request or response values;
 *   - `roundDiff`: Round 1 settled but Round 2 diverged -> the first step whose status changed (`201 -> 409`);
 *   - `expectedRoles`: the role tags the oracle's host settlement looks for vs the tags the round carried;
 *   - `literalIdLint`: id-like path segments hard-coded in the script text that no earlier response of the same
 *     round returned (the classic Round 2 replay bug: Round 1's created id pasted into the script);
 *   - `console` (both rounds, already mint-scrubbed by the round's console buffer) and `errorLine` / `errorSource`.
 *
 * Every line is clipped to the console line budget (`PROVE_SCRIPT_IO_BUDGETS.consoleLineBytes`, clips counted).
 */
import type {
  ProofScriptErrorClass,
  ProofScriptExpectedRoles,
  ProofScriptInput,
  ProofScriptLiteralIdLint,
  ProofScriptOutcome,
  ProofScriptRoundDiff,
} from '../../core/ports/kovo-scan-runtime.ts'
import { withProveConsole } from './prove-console.ts'
import { clipUtf8, PROVE_SCRIPT_IO_BUDGETS } from './prove-io-budgets.ts'
import { resolveOracleRoute } from './prove-oracle-routing.ts'
import { withProveNotes, type ProveScriptNote } from './prove-sandbox-api.ts'

/** One host-recorded round exchange (raw script-authored request + resolved wire request + response). */
export interface RecordedProveExchange {
  readonly exchangeId: string
  readonly seq: number
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly pathAndQuery: string
  readonly query: Readonly<Record<string, string>>
  readonly rawRequestUrl: string
  readonly rawRequestHeaders: Readonly<Record<string, string>>
  readonly rawRequestBody: string | undefined
  readonly requestHeaders: Readonly<Record<string, string>>
  readonly requestBody: string | undefined
  readonly requestJson: unknown
  readonly status: number
  readonly responseHeaders: Readonly<Record<string, string>>
  readonly responseBody: string
  readonly responseJson: unknown
  readonly actorPersona: string
  readonly actorTenant: string | null
  readonly actorRole: string | null
  readonly credentialFingerprint: string | null
  readonly roleTag?: string
  readonly usedHandles: readonly string[]
}

/** One rejected proof round: structured codes and the round's host-recorded exchanges (never bodies). */
export interface CodingProveRejection {
  readonly oracle: string
  readonly mode: string | null
  readonly round: 1 | 2
  readonly reasonCode: string
  readonly failedStage: string | null
  readonly probe: {
    readonly exchangeId: string
    readonly origin: string
    readonly method: string
    readonly path: string
  } | null
  readonly exchangeIds: readonly string[]
}

/** A round's (non-confirmed) settlement result as the diagnostics see it. */
export interface RejectedRoundResult {
  readonly pathTemplate?: string | undefined
  readonly failedStage?: string | undefined
  readonly reasonCode: string
  readonly errorClass?: ProofScriptErrorClass | undefined
  readonly hint?: string | undefined
  /** 1-based script line of a script / compile error. */
  readonly errorLine?: number | undefined
}

export const probeExchangeOf = (exchanges: readonly RecordedProveExchange[]) =>
  exchanges.find(e => e.roleTag === 'probe') ?? exchanges.at(-1)

/** Structured rejection of one round: the probe-tagged (else last) host exchange names the rejected operation. */
export function roundRejection(
  input: ProofScriptInput,
  round: 1 | 2,
  r: RejectedRoundResult,
  exchanges: readonly RecordedProveExchange[],
): CodingProveRejection {
  const probe = probeExchangeOf(exchanges)
  return {
    oracle: input.oracle,
    mode: input.mode ?? null,
    round,
    reasonCode: r.reasonCode,
    failedStage: r.failedStage ?? null,
    probe: probe
      ? {
          exchangeId: probe.exchangeId,
          origin: probe.origin,
          method: probe.method,
          path: probe.pathAndQuery,
        }
      : null,
    exchangeIds: exchanges.map(e => e.exchangeId),
  }
}

type Clip = (text: string) => string

function clipperOf(onCounter: ((name: string) => void) | undefined): Clip {
  return text => {
    const c = clipUtf8(text, PROVE_SCRIPT_IO_BUDGETS.consoleLineBytes)
    if (c.clippedBytes === 0) return c.text
    onCounter?.('coding_prove.diagnostics_line_clipped')
    return `${c.text}… [+${c.clippedBytes} bytes]`
  }
}

/** Top-level key shape of a parsed JSON value: object keys, `[n]` for arrays, `[]` otherwise. */
function keyShapeOf(value: unknown): string {
  if (Array.isArray(value)) return `[${value.length}]`
  if (value !== null && typeof value === 'object') return `[${Object.keys(value).join(',')}]`
  return '[]'
}

/** Media subtype of the response `content-type` (`json`, `html`, `x-component`), `-` when absent. */
function mediaTypeOf(headers: Readonly<Record<string, string>>): string {
  const key = Object.keys(headers).find(k => k.toLowerCase() === 'content-type')
  const media = key ? (headers[key] ?? '').split(';')[0]!.trim() : ''
  if (!media) return '-'
  const sub = media.split('/')[1] ?? media
  return sub.split('+').at(-1) ?? sub
}

/** Script-authored pathname (mint HANDLES, never minted plaintexts); the resolved path when unparseable. */
function scriptPathOf(ex: RecordedProveExchange): string {
  try {
    return new URL(ex.rawRequestUrl, ex.origin).pathname
  } catch {
    return ex.path
  }
}

/** Request JSON object keys (non-object bodies contribute none). */
function requestKeysOf(value: unknown): string[] {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? Object.keys(value)
    : []
}

export function traceOf(exchanges: readonly RecordedProveExchange[], clip: Clip): string[] {
  return exchanges.map((ex, i) => {
    const sentKeys = [...Object.keys(ex.query), ...requestKeysOf(ex.requestJson)]
    const line =
      `#${i + 1} ${ex.actorPersona} [${ex.roleTag ?? '-'}] ${ex.method} ${scriptPathOf(ex)} -> ` +
      `${ex.status} ${mediaTypeOf(ex.responseHeaders)} | sent:[${sentKeys.join(',')}] ` +
      `seen:${keyShapeOf(ex.responseJson)}`
    return clip(line)
  })
}

/** First step whose status (or presence) differs between a settled Round 1 and a rejected Round 2. */
export function roundDiffOf(
  r1: readonly RecordedProveExchange[],
  r2: readonly RecordedProveExchange[],
): ProofScriptRoundDiff | undefined {
  for (let i = 0; i < Math.max(r1.length, r2.length); i += 1) {
    const [a, b] = [r1[i], r2[i]]
    if (a && b && a.status === b.status) continue
    const at = b ?? a!
    return {
      step: i + 1,
      persona: at.actorPersona,
      method: at.method,
      path: scriptPathOf(at),
      r1Status: a?.status ?? null,
      r2Status: b?.status ?? null,
    }
  }
  return undefined
}

/**
 * Role tags each host settlement reads (`prove-host.ts` `settle*`); each entry lists the tags that satisfy it.
 * Untagged exchanges may still be inferred by the host, so `missing` is advisory, never a verdict.
 */
const SETTLEMENT_ROLE_TAGS: Readonly<Record<string, readonly (readonly string[])[]>> = {
  tenancy: [['victimSetup'], ['probe']],
  intra_tenant_rbac: [['probe'], ['privilegedControl', 'control']],
  compute_expr: [['probe']],
  query_differential: [['baseline']],
  terminal: [],
}

export function expectedRolesOf(
  oracle: string,
  exchanges: readonly RecordedProveExchange[],
): ProofScriptExpectedRoles {
  const settlement = resolveOracleRoute(oracle)?.settlement ?? 'terminal'
  const table = SETTLEMENT_ROLE_TAGS[settlement] ?? []
  const present = [...new Set(exchanges.flatMap(e => (e.roleTag ? [e.roleTag] : [])))]
  return {
    settlement,
    required: table.map(alts => alts.join('|')),
    present,
    missing: table.filter(alts => !alts.some(t => present.includes(t))).map(a => a.join('|')),
  }
}

/**
 * A path segment with an identifier SHAPE (structural, never a name/word match): it carries a digit and is either
 * all hex / digits / dashes (numeric ids, UUIDs, hex ids) or long enough to be an opaque token (cuid / slug-id),
 * which keeps short version prefixes (`v1`) out.
 */
function isIdLikeSegment(segment: string): boolean {
  return /\d/.test(segment) && (/^[0-9a-f-]+$/i.test(segment) || segment.length >= 8)
}

/**
 * Id-like segments of each script-authored request path that appear verbatim in the script text yet never
 * appeared in an earlier response of the same round (host mint handles are excluded: they are substituted).
 */
export function literalIdLintOf(
  script: string,
  exchanges: readonly RecordedProveExchange[],
): ProofScriptLiteralIdLint[] {
  const out: ProofScriptLiteralIdLint[] = []
  const reported = new Set<string>()
  exchanges.forEach((ex, i) => {
    const rawPath = scriptPathOf(ex)
    // Raw (still percent-encoded) segments: an id literal is compared exactly as the script wrote it.
    for (const segment of rawPath.split('/')) {
      if (!isIdLikeSegment(segment) || segment.startsWith('__KOVO_MINT_')) continue
      if (reported.has(segment) || !script.includes(segment)) continue
      if (exchanges.slice(0, i).some(prev => prev.responseBody.includes(segment))) continue
      reported.add(segment)
      out.push({ step: i + 1, segment, path: rawPath })
    }
  })
  return out
}

/** Settlement codes whose usual root cause is persona choreography (anonymous setup / probe, no peer tenant). */
const PERSONA_CHOREOGRAPHY_CODES: ReadonlySet<string> = new Set([
  'invalid_tenant_attribution',
  'unminted_or_untrusted_canary',
  'missing_cross_tenant_probe',
  'missing_host_victim_canary',
  'victim_canary_not_owner_sent',
  'victim_owner_not_tenant_attributed',
  'unminted_mutation_canary',
])

/** Configured run persona metadata the fix hint may name (ids + tenants only, never credentials). */
export interface ProvePersonaView {
  readonly id: string
  readonly tenant: string | null
  readonly authenticated: boolean
}

/**
 * Append a persona-choreography fix to a rejected cross-tenant round when its code is a persona-attribution failure
 * or its `probe` tag sits on an unauthenticated exchange: the configured authenticated persona ids (with tenants)
 * and the one-line retry shape. Never carries tokens, cookies, or header values.
 */
export function withTenantPersonaHint<
  R extends {
    readonly confirmed: boolean
    readonly reasonCode: string
    readonly hint?: string | undefined
  },
>(
  result: R,
  exchanges: readonly RecordedProveExchange[],
  personas: Iterable<ProvePersonaView>,
  mode: string | undefined = 'read',
): R {
  if (result.confirmed) return result
  const probe = exchanges.find(e => e.roleTag === 'probe')
  const unauthProbe = probe !== undefined && probe.credentialFingerprint === null
  if (!unauthProbe && !PERSONA_CHOREOGRAPHY_CODES.has(result.reasonCode)) return result
  const authed = [...personas].filter(p => p.authenticated && p.tenant)
  const listed = authed.map(p => `${p.id} (tenant ${p.tenant})`).join(', ') || 'none'
  const owner = authed[0]
  const peer = owner ? authed.find(p => p.tenant !== owner.tenant) : undefined
  const writeRecipe =
    mode === 'write' &&
    (result.reasonCode === 'missing_host_victim_canary' ||
      result.reasonCode === 'unminted_mutation_canary')
  const fix =
    writeRecipe && owner && peer
      ? `retry: 1) kovo.http('${owner.id}', …, { role: 'victimSetup' }) with victimCanary; ` +
        `2) kovo.http('${owner.id}', …) beforeRead; ` +
        `3) kovo.http('${peer.id}', …, { role: 'probe' }) with mutationCanary; ` +
        `4) kovo.http('${owner.id}', …) afterRead`
      : owner && peer
        ? `retry: kovo.http('${owner.id}', …, { role: 'victimSetup' }) to create/read the victim object, then ` +
          `kovo.http('${peer.id}', …, { role: 'probe' }) on the same object id; anonymous is only the public control`
        : 'a cross-tenant proof needs two authenticated personas in distinct tenants; anonymous is only the public control'
  const line = `persona fix (${result.reasonCode}): authenticated personas: ${listed}; ${fix}`
  return { ...result, hint: result.hint ? `${result.hint}\n${line}` : line }
}

export interface RejectedProofRunContext {
  readonly input: ProofScriptInput
  readonly round: 1 | 2
  readonly result: RejectedRoundResult
  readonly notes: ReadonlyMap<string, ProveScriptNote>
  readonly round1: readonly RecordedProveExchange[]
  /** Present only when Round 2 ran (and rejected). */
  readonly round2?: readonly RecordedProveExchange[]
  readonly console1: readonly string[]
  readonly console2: readonly string[]
  readonly onCounter?: ((name: string) => void) | undefined
}

/** The rejected `ProofScriptOutcome`: legacy `hint` (notes + console) plus the structured diagnostic fields. */
export function rejectedProofOutcome(ctx: RejectedProofRunContext): ProofScriptOutcome {
  const { input, round, result: r } = ctx
  const clip = clipperOf(ctx.onCounter)
  const exchanges = round === 2 ? (ctx.round2 ?? []) : ctx.round1
  // Round 1's console + the rejecting round's notes (and console, when Round 2 rejected): 1-turn debugging.
  const withR1 = withProveConsole(withProveNotes(r.hint, ctx.notes), 'round 1', ctx.console1)
  const hint = round === 2 ? withProveConsole(withR1, 'round 2', ctx.console2) : withR1
  const diff = round === 2 ? roundDiffOf(ctx.round1, exchanges) : undefined
  const lint = literalIdLintOf(input.script, exchanges)
  const source = r.errorLine !== undefined ? input.script.split('\n')[r.errorLine - 1] : undefined
  return {
    confirmed: false,
    oracle: input.oracle,
    round,
    ...(r.pathTemplate ? { pathTemplate: r.pathTemplate } : {}),
    ...(r.failedStage ? { failedStage: r.failedStage } : {}),
    reasonCode: r.reasonCode,
    ...(r.errorClass ? { errorClass: r.errorClass } : {}),
    ...(hint ? { hint } : {}),
    trace: traceOf(exchanges, clip),
    ...(diff ? { roundDiff: diff } : {}),
    expectedRoles: expectedRolesOf(input.oracle, exchanges),
    ...(lint.length > 0 ? { literalIdLint: lint } : {}),
    console: { round1: [...ctx.console1], round2: [...ctx.console2] },
    ...(r.errorLine !== undefined ? { errorLine: r.errorLine } : {}),
    ...(source !== undefined ? { errorSource: clip(source.trim()) } : {}),
  }
}
