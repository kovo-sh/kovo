/**
 * Secret-free rejection detail lines for a rejected `--prove` round (`layer: verify`), appended to the diagnostic so the
 * author learns WHY a setup-level reject tripped without reading raw wire data:
 *   - `intervening_share_or_grant`: the offending grant hop(s) the kernel reason names (matched by host exchange id)
 *     and the redeemer probe, each as `#step persona [roleTag] METHOD masked-path -> status carriers[...]`, where every
 *     token-shaped path segment / query value / request JSON string leaf renders only as `<charset-class:length>`; a
 *     named grant outside the round (a run-wide / earlier-round grant) resolves off the run fact log as
 *     `run-wide <exchangeId> actor METHOD masked-path -> status` (the path only, never its query or body);
 *     A kernel run-wide prior-grant veto (`run-wide grant <id>`) appends a `grant scope:` clause to the redeemer
 *     (else last) line: the grant seats the shared persona pair run-wide, so a fresh-resource re-anchor repeats the
 *     veto (`witness.citation.scope` of `ProveRejectionDiff` v1);
 *   - `guard_anchor_*` binding stages: the probe operation's nearest host-VERIFIED route guard (`relPath:line`, symbol,
 *     required role) from a mounted guard-anchor port plus the live wire-premise route, else the resolver's unresolved
 *     reason (production mounts the port `unavailable`: no guard line);
 *   - `true_not_baseline_equivalent` (query differential): baseline vs true-arm status / body length / JSON key shape;
 *   - a `file_boundary` stage reject: every registry arm's method, masked path and status (non-2xx with a masked,
 *     `redact()`ed body snippet), so an arm-method mismatch or a non-2xx variant is read off one line;
 *   - a `control_legitimacy` stage reject: every recorded denied-control arm's status and route parity with the probe;
 *   - a `terminal_oracle` `oracle_disagreement` reject: each control arm (status, route parity, credential presence)
 *     and the probe arm (status, media type, JSON shape incl. empty collections, request delta vs its control);
 *   - an `oob_custody` stage reject: which round exchanges carried a minted handle and the host OOB binding recipe;
 *   - any reject whose direct probe was denied (`401` / `403` / `404`): a reflection-safe host canary sweep over the run
 *     fact log (`canary_seen_in=<exchangeId> #step METHOD masked-path`, see {@link canarySweepLines}).
 * Request headers (credentials) are never rendered; the canary sweep only tests them for canary containment. Each line
 * is clipped by the diagnostic renderer's console line budget.
 */
import type { HostExchangeFact } from '../../host-fact-log.ts'
import { buildOracleFactGraph } from '../../kernel/oracles/tenancy-visibility.ts'
import { oracleFactId } from '../../kernel/fact-graph/oracle-fact-adapter.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { redact } from '../../redact.ts'
import { GUARD_ANCHOR_STAGE_PREFIX } from '../leads/reject-lattice.ts'
import { walkJsonBfs } from '../inline/live-tenancy-baseline-helpers.ts'
import {
  ORACLE_SPEC_REGISTRY,
  type ProveSettlementKind,
  ROUTE_ORACLE_SPECS,
} from './oracle-spec-registry.ts'
import { findHandleSpans } from './prove-handle-subst.ts'
import { clipUtf8, PROVE_SCRIPT_IO_BUDGETS } from './prove-io-budgets.ts'
import { toRbacExchange } from './prove-exchange-views.ts'
import type { ProveGuardAnchorPort } from './prove-host-core.ts'
import { LIVE_PREMISE_ADVICE } from './prove-rbac-premise-source.ts'
import { evidenceFactLog, type ProveEvidenceBinding } from './prove-host-ports.ts'
import {
  probeExchangeOf,
  type RecordedProveExchange,
  type RejectedRoundResult,
} from './prove-rejection-diagnostics.ts'
import { citedIdsOf, runWideGrantIdsOf } from './prove-rejection-facts.ts'
import {
  everyCode,
  isDigitCode,
  isHexCode,
  isUrlTokenCode,
  markupTextOf,
  someCode,
} from './prove-rejection-trace.ts'

/** The kernel reject of a share/grant (or owner-issued handle) that reached the caller inside the proof window. */
const GRANT_CONTAMINATION_CODE = 'intervening_share_or_grant'
/** The query-differential kernel reject of a true arm that is not structurally baseline-equivalent. */
const QUERY_DIFF_TRUE_DIVERGED_CODE = 'true_not_baseline_equivalent'
/** The single-hop terminal kernel reject whose recorded probe / control arms do not show the oracle's differential. */
const ORACLE_DISAGREEMENT_CODE = 'oracle_disagreement'

export interface ProveRejectionDetailInput {
  readonly result: RejectedRoundResult
  /** The rejecting round's host-recorded exchanges (step numbers are 1-based indexes into this list). */
  readonly exchanges: readonly RecordedProveExchange[]
  readonly guardAnchors: ProveGuardAnchorPort
  /** The run fact log binding: resolves a named grant recorded outside this round (`unbound`: none to resolve). */
  readonly evidence: ProveEvidenceBinding
}

/** `value` is the canonical `8-4-4-4-12` hex UUID layout (charset syntax only). */
function isUuidShape(value: string): boolean {
  if (value.length !== 36) return false
  for (let i = 0; i < 36; i++) {
    const c = value.charCodeAt(i)
    if (i === 8 || i === 13 || i === 18 || i === 23 ? c !== 45 : !isHexCode(c)) return false
  }
  return true
}

/** Three non-empty `A-Za-z0-9_-` parts joined by `.` (a compact JWS / JWT layout). */
function isDotted3Shape(value: string): boolean {
  const parts = value.split('.')
  return parts.length === 3 && parts.every(p => p.length > 0 && everyCode(p, isUrlTokenCode))
}

/** Whitespace / control code unit (`<= 0x20`, NBSP). */
const isSpaceCode = (c: number): boolean => c <= 32 || c === 160

/**
 * Charset class + length of a token-shaped value (`<uuid:36>`, `<hex:32>`, `<dotted3:180>`), never the value itself;
 * `null` for short / spaced / digit-free short values (enum literals, words) that are not opaque tokens. Classes are
 * charset syntax read off code units (no class-label regex ladder).
 */
function tokenShapeOf(value: string): string | null {
  if (value.length < 8 || someCode(value, isSpaceCode)) return null
  if (!someCode(value, isDigitCode) && value.length < 16) return null
  const cls = isUuidShape(value)
    ? 'uuid'
    : isDotted3Shape(value)
      ? 'dotted3'
      : everyCode(value, isDigitCode)
        ? 'digits'
        : everyCode(value, isHexCode)
          ? 'hex'
          : everyCode(value, isUrlTokenCode)
            ? 'base64url'
            : 'opaque'
  return `<${cls}:${value.length}>`
}

/**
 * A request path segment is an id/token slot when the shared route-shape normalizer folds it to `:id` (UUID, numeric,
 * long-hex) or it is a digit-bearing opaque token; a digit-free route word (`organization_members`) is route
 * vocabulary and is never masked, whatever its length.
 */
const isPathIdSegment = (seg: string): boolean =>
  normalizePathTemplate(`/${seg}`) === '/:id' || someCode(seg, isDigitCode)

/** The request path with every id/token-shaped (raw, still %-encoded) segment masked to its charset shape. */
const maskedPathOf = (path: string): string =>
  path
    .split('/')
    .map(seg => (isPathIdSegment(seg) ? (tokenShapeOf(seg) ?? seg) : seg))
    .join('/')

/** Token-shaped request carriers (query values, JSON string leaves, a bare token body) as `where=<class:len>`. */
function tokenCarriersOf(ex: RecordedProveExchange): string[] {
  const out: string[] = []
  for (const [key, value] of Object.entries(ex.query)) {
    const shape = tokenShapeOf(value)
    if (shape) out.push(`query.${key}=${shape}`)
  }
  const root = ex.requestJson
  if (root !== null && typeof root === 'object') {
    const paths = new WeakMap<object, string>([[root, 'body']])
    const walk = walkJsonBfs(root, node => {
      const base = paths.get(node) ?? 'body'
      for (const [key, value] of Object.entries(node)) {
        const path = `${base}.${key}`
        if (value !== null && typeof value === 'object') {
          if (!paths.has(value)) paths.set(value, path)
        } else if (typeof value === 'string') {
          const shape = tokenShapeOf(value)
          if (shape) out.push(`${path}=${shape}`)
        }
      }
    })
    if (walk.exhausted) out.push('…walk_exhausted')
  } else if (typeof ex.requestBody === 'string') {
    const shape = tokenShapeOf(ex.requestBody.trim())
    if (shape) out.push(`body=${shape}`)
  }
  return out
}

/** `#step persona [roleTag] METHOD masked-path -> status carriers[...]` (secret-free). */
function hopSummaryOf(ex: RecordedProveExchange, step: number): string {
  const tag = ex.roleTag ? ` [${ex.roleTag}]` : ''
  const carriers = tokenCarriersOf(ex)
  return (
    `#${step} ${ex.actorPersona}${tag} ${ex.method} ${maskedPathOf(ex.path)} -> ${ex.status}` +
    ` carriers[${carriers.join(', ')}]`
  )
}

/** Named grant ids outside the round, resolved off the run fact log (secret-free: masked path, no query / body). */
function runWideGrantLines(
  named: ReadonlySet<string>,
  exchanges: readonly RecordedProveExchange[],
  evidence: ProveEvidenceBinding,
): string[] {
  const factLog = evidenceFactLog(evidence)
  if (!factLog) return []
  const inRound = new Set(exchanges.map(ex => ex.exchangeId))
  return [...named].flatMap(id => {
    const fact = inRound.has(id) ? undefined : factLog.getExchange(id)
    if (!fact) return []
    const path = fact.pathAndQuery.split('?', 1)[0]!
    return [
      `grant hop: run-wide ${id} ${fact.actor ?? 'unattributed'} ${fact.method} ${maskedPathOf(path)} -> ` +
        `${fact.status ?? 'no-status'} (recorded outside this round)`,
    ]
  })
}

function grantContaminationLines(
  result: RejectedRoundResult,
  exchanges: readonly RecordedProveExchange[],
  evidence: ProveEvidenceBinding,
): string[] {
  // The kernel's typed grant citation (a FactGraph key `exchangeId#seq` names the same in-round hop as its exchange id).
  const named = new Set(citedIdsOf(result.citations, 'grant'))
  const grants = exchanges.flatMap((ex, i) =>
    named.has(ex.exchangeId) ? [{ ex, step: i + 1 }] : [],
  )
  const lines = [
    ...grants.map(g => `grant hop: ${hopSummaryOf(g.ex, g.step)}`),
    ...runWideGrantLines(named, exchanges, evidence),
  ]
  if (lines.length === 0) {
    lines.push("grant hop: outside this round's transcript (a run-wide / earlier-round grant)")
  }
  const probe = probeExchangeOf(exchanges)
  if (probe && !grants.some(g => g.ex === probe)) {
    lines.push(`redeemer hop (probe): ${hopSummaryOf(probe, exchanges.indexOf(probe) + 1)}`)
  }
  const runWide = runWideGrantIdsOf(result.citations)
  if (runWide.length > 0) {
    // The scope qualifies the prober's persona pair: it rides the redeemer (else last) line, never a new hop line.
    const scope =
      `grant scope: run-wide grant ${runWide.join(', ')} seats the shared persona pair` +
      `${probe ? ` (prober ${probe.actorPersona})` : ''} for every resource of this run, so a fresh-resource ` +
      're-anchor on this pair repeats the veto: switch to distinct principals or a non-tenancy class'
    lines[lines.length - 1] += `; ${scope}`
  }
  return lines
}

/** Canonical role per registry role tag (canonical + synonyms) of `roles`, across every mode `settlement` evaluates. */
function settlementArmTagsOf(
  settlement: ProveSettlementKind,
  roles: readonly string[],
): ReadonlyMap<string, string> {
  const tags = new Map<string, string>()
  for (const spec of ROUTE_ORACLE_SPECS.filter(s => s.settlement === settlement)) {
    for (const m of spec.modes) {
      for (const role of roles.filter(r => m.requiredRoles.includes(r))) {
        for (const tag of [role, ...(m.roleAliases[role] ?? [])])
          if (!tags.has(tag)) tags.set(tag, role)
      }
    }
  }
  return tags
}

/** Registry arms the `file_boundary` kernel compares (method, chronology, 2xx); `query_differential` baseline / true. */
const FILE_BOUNDARY_ARMS = settlementArmTagsOf('file_boundary', [
  'baseline',
  'benignControl',
  'variant',
])
const QUERY_DIFF_ARMS = settlementArmTagsOf('query_differential', ['baseline', 'trueArm'])

/**
 * Denied-control role tags: the terminal settlement's `role:'control'` plus every kernel v8 family's registry control
 * role fields (and synonyms) its control-legitimacy stage reads.
 */
const CONTROL_TAGS: ReadonlySet<string> = new Set([
  'control',
  ...ORACLE_SPEC_REGISTRY.flatMap(spec =>
    spec.kind === 'v8_family'
      ? spec.modes.flatMap(m => m.controlRoles.flatMap(r => [r, ...(m.roleAliases[r] ?? [])]))
      : [],
  ),
])

const isHttp2xx = (status: number): boolean => status >= 200 && status < 300

/** `#step METHOD masked-path -> status` (path only: never the query, body or headers). */
const armOf = (ex: RecordedProveExchange, step: number): string =>
  `#${step} ${ex.method} ${maskedPathOf(ex.path)} -> ${ex.status}`

/**
 * A secret-free response snippet: markup dropped (shared `scanMarkup` tokenizer), whitespace collapsed, every token-
 * shaped word masked to its shape, then credential-shape `redact()`. The input is pre-clipped to the console line
 * budget; the diagnostic renderer clips (and counts) the full line.
 */
function reasonSnippetOf(ex: RecordedProveExchange): string {
  const body = clipUtf8(ex.responseBody, PROVE_SCRIPT_IO_BUDGETS.consoleLineBytes)
  const words = markupTextOf(body.text)
    .split(/\s+/)
    .filter(w => w.length > 0)
    .map(w => tokenShapeOf(w) ?? w)
  if (words.length === 0) return ''
  return ` reason "${redact(words.join(' '))}${body.clippedBytes > 0 ? '…' : ''}"`
}

/** Top-level JSON shape: `rows=<n>` for an array, `keys{k,list[n]}` for an object, `non-json` otherwise. */
function jsonShapeOf(value: unknown): string {
  if (Array.isArray(value)) return `rows=${value.length}`
  if (value === null || typeof value !== 'object') return 'non-json'
  const keys = Object.entries(value).map(([k, v]) => {
    const key = tokenShapeOf(k) ?? k
    return Array.isArray(v) ? `${key}[${v.length}]` : key
  })
  return `keys{${keys.join(',')}}`
}

const firstTagged = (
  exchanges: readonly RecordedProveExchange[],
  tags: ReadonlyMap<string, string>,
  role: string,
): number => exchanges.findIndex(e => e.roleTag !== undefined && tags.get(e.roleTag) === role)

/** Baseline vs true-arm structural difference of a `true_not_baseline_equivalent` reject (counts, never bodies). */
function queryDiffShapeLines(exchanges: readonly RecordedProveExchange[]): string[] {
  const b = firstTagged(exchanges, QUERY_DIFF_ARMS, 'baseline')
  const t = firstTagged(exchanges, QUERY_DIFF_ARMS, 'trueArm')
  if (b < 0 || t < 0) return []
  const [base, tru] = [exchanges[b]!, exchanges[t]!]
  const facts = (ex: RecordedProveExchange) =>
    [String(ex.status), `len=${ex.responseBody.length}`, jsonShapeOf(ex.responseJson)] as const
  const [fb, ft] = [facts(base), facts(tru)]
  const differs = (['status', 'length', 'shape'] as const).filter((_, i) => fb[i] !== ft[i])
  return [
    `true vs baseline: baseline #${b + 1} ${fb.join(' ')} | true arm #${t + 1} ${ft.join(' ')}; differs ` +
      `[${differs.join(', ') || 'normalized body only'}]`,
  ]
}

/** Every recorded `file_boundary` registry arm: method + masked path + status (non-2xx: a masked reason snippet). */
function fileBoundaryArmLines(exchanges: readonly RecordedProveExchange[]): string[] {
  return exchanges.flatMap((ex, i) => {
    const role = ex.roleTag === undefined ? undefined : FILE_BOUNDARY_ARMS.get(ex.roleTag)
    if (role === undefined) return []
    const reason = isHttp2xx(ex.status) ? '' : reasonSnippetOf(ex)
    return [`file_boundary arm ${role}: ${armOf(ex, i + 1)}${reason}`]
  })
}

/** Each recorded denied-control arm's status and route parity with the probe (none recorded: says so). */
function controlArmLines(exchanges: readonly RecordedProveExchange[]): string[] {
  const probe = probeExchangeOf(exchanges)
  const route = (ex: RecordedProveExchange) => `${ex.method} ${ex.path}`
  const lines = exchanges.flatMap((ex, i) => {
    if (ex.roleTag === undefined || !CONTROL_TAGS.has(ex.roleTag)) return []
    const parity = probe ? (route(ex) === route(probe) ? 'same' : 'different') : 'no probe'
    return [
      `control arm [${ex.roleTag}] ${ex.actorPersona}: ${armOf(ex, i + 1)} ` +
        `(${isHttp2xx(ex.status) ? 'served 2xx, not denied' : 'not 2xx'}; probe method+path: ${parity})`,
    ]
  })
  return lines.length > 0
    ? lines
    : [
        "control arm: none recorded in a denied-control slot (the kovo.diff control arm or the family's control slot)",
      ]
}

/** The response's media type (`content-type` sans parameters, lower-cased; `none` when unset). */
function mediaTypeOf(ex: RecordedProveExchange): string {
  const header = Object.entries(ex.responseHeaders).find(
    ([k]) => k.toLowerCase() === 'content-type',
  )
  return header?.[1].split(';', 1)[0]!.trim().toLowerCase() || 'none'
}

/** Recorded request facts a terminal arm differs on: host-attested credential, query values, request body. */
function requestDeltaOf(probe: RecordedProveExchange, control: RecordedProveExchange): string[] {
  // The recorded wire query component (raw, order-preserving): never the folded query record.
  const rawQuery = (ex: RecordedProveExchange) => ex.pathAndQuery.split('?').slice(1).join('?')
  return [
    probe.actorPersona !== control.actorPersona ||
    probe.credentialFingerprint !== control.credentialFingerprint
      ? 'credential'
      : '',
    rawQuery(probe) === rawQuery(control) ? '' : 'query',
    (probe.requestBody ?? '') === (control.requestBody ?? '') ? '' : 'body',
  ].filter(d => d !== '')
}

/**
 * The `oracle_disagreement` single-hop arms (secret-free): each `control` arm's status, route parity with the probe and
 * credential presence; the probe's status, media type, top-level JSON shape (empty collections as `key[0]` /
 * `rows=0`) and which request facts differ from the same-route (else first) control.
 */
function terminalArmLines(exchanges: readonly RecordedProveExchange[]): string[] {
  const probe = probeExchangeOf(exchanges)
  if (probe === undefined) return []
  const route = (ex: RecordedProveExchange) => `${ex.method.toUpperCase()} ${ex.path}`
  const controls = exchanges.filter(ex => ex !== probe && ex.roleTag === 'control')
  const lines = controls.map(ex => {
    const parity = route(ex) === route(probe) ? 'same' : 'different'
    const auth = ex.credentialFingerprint === null ? 'no credential' : 'credentialed'
    return (
      `terminal arm control ${ex.actorPersona}: ${armOf(ex, exchanges.indexOf(ex) + 1)} ` +
      `(probe method+path: ${parity}; ${auth})`
    )
  })
  if (controls.length === 0) lines.push('terminal arm control: none recorded in the control slot')
  const twin = controls.find(ex => route(ex) === route(probe)) ?? controls[0]
  const delta = twin === undefined ? null : requestDeltaOf(probe, twin)
  const vs =
    delta === null
      ? 'no control to compare'
      : `differs from control #${exchanges.indexOf(twin!) + 1} in [${delta.join(', ') || 'nothing'}]`
  lines.push(
    `terminal arm probe ${probe.actorPersona}: ${armOf(probe, exchanges.indexOf(probe) + 1)} ` +
      `${mediaTypeOf(probe)} ${jsonShapeOf(probe.responseJson)}; ${vs}`,
  )
  return lines
}

/** Which round exchanges carried a minted handle (the probe in particular) plus the host OOB binding recipe. */
function oobBindingLines(exchanges: readonly RecordedProveExchange[]): string[] {
  const carriers = exchanges.flatMap((ex, i) => (ex.usedHandles.length > 0 ? [`#${i + 1}`] : []))
  const probe = probeExchangeOf(exchanges)
  return [
    `oob binding: minted-handle carriers [${carriers.join(', ')}]; probe ` +
      `${probe && probe.usedHandles.length > 0 ? 'carries' : 'does NOT carry'} a minted handle. Bind the callback: ` +
      "const u = kovo.mint('oobCanary', { carrier }) sent verbatim in the kovo.diff probe arm (inert twin in the " +
      'control arm)',
  ]
}

function nearestVerifiedGuardLines(
  port: ProveGuardAnchorPort,
  exchanges: readonly RecordedProveExchange[],
): string[] {
  const probe = probeExchangeOf(exchanges)
  if (port.kind !== 'mounted' || !probe) return []
  const view = toRbacExchange(probe)
  const fact = buildOracleFactGraph([view]).exchangesById.get(oracleFactId(view))
  if (!fact) return []
  const res = port.resolve({ operationKey: fact.operationKey })
  if (res.kind === 'unresolved') {
    return [`guard anchor: no host-verified route guard for ${fact.operationKey} (${res.reason})`]
  }
  const { symbol, requiredRole } = res.verdict
  return [
    `guard anchor: nearest host-verified guard ${res.anchor} (symbol ${symbol}, requiredRole ${requiredRole}); ` +
      LIVE_PREMISE_ADVICE,
  ]
}

/** Direct-probe denials that make a sibling route's cross-tenant read worth surfacing (unauthorized / forbidden / hidden). */
const DENIED_PROBE_STATUSES: ReadonlySet<number> = new Set([401, 403, 404])

/**
 * The plaintext each opaque `__KOVO_MINT_*__` handle of `raw` (script text) resolved to in `resolved` (the wire text the
 * host substituted): the literal text around every handle must match byte-for-byte, so a misaligned carrier (or two
 * adjacent handles with no literal between them) yields no further plaintexts (fail closed: no sweep for that carrier).
 */
function resolvedMintPlaintextsOf(
  raw: string | undefined,
  resolved: string | undefined,
): ReadonlyMap<string, string> {
  const out = new Map<string, string>()
  if (raw === undefined || resolved === undefined) return out
  const spans = findHandleSpans(raw)
  let rawAt = 0
  let resAt = 0
  for (const [i, span] of spans.entries()) {
    const lead = raw.slice(rawAt, span.start)
    if (!resolved.startsWith(lead, resAt)) return out
    resAt += lead.length
    const next = spans[i + 1]
    const trail = raw.slice(span.end, next ? next.start : raw.length)
    if (next && trail.length === 0) return out
    const end = next ? resolved.indexOf(trail, resAt) : resolved.length - trail.length
    if (end <= resAt || (!next && !resolved.endsWith(trail))) return out
    out.set(span.handle, resolved.slice(resAt, end))
    rawAt = span.end
    resAt = end
  }
  return out
}

/**
 * Host-minted canary plaintexts a cross-tenant owner (principal_b: another persona in another named tenant than the
 * prober, its send accepted 2xx) carried in this round: a self-substituting formatted mint is its own `usedHandles`
 * entry; an opaque handle resolves by aligning the script text with the wire text (URL and body). Token-shaped only, so
 * a short value can never match an unrelated response byte run.
 */
function ownerCanariesOf(
  exchanges: readonly RecordedProveExchange[],
  probe: RecordedProveExchange,
): ReadonlyMap<string, string> {
  const owners = new Map<string, string>()
  for (const ex of exchanges) {
    const crossTenant = ex.actorTenant !== null && ex.actorTenant !== probe.actorTenant
    if (ex === probe || ex.actorPersona === probe.actorPersona || !crossTenant) continue
    if (!isHttp2xx(ex.status) || ex.usedHandles.length === 0) continue
    const used = new Set(ex.usedHandles)
    const resolvedUrl = ex.rawRequestUrl.startsWith('/')
      ? ex.pathAndQuery
      : `${ex.origin}${ex.pathAndQuery}`
    const resolved = new Map([
      ...resolvedMintPlaintextsOf(ex.rawRequestUrl, resolvedUrl),
      ...resolvedMintPlaintextsOf(ex.rawRequestBody, ex.requestBody),
    ])
    for (const handle of used) {
      const plaintext = findHandleSpans(handle).length === 0 ? handle : resolved.get(handle)
      if (plaintext !== undefined && tokenShapeOf(plaintext) !== null && !owners.has(plaintext)) {
        owners.set(plaintext, ex.actorPersona)
      }
    }
  }
  return owners
}

/** Whether `text` holds the canary verbatim or percent-encoded (a form / query carrier encodes an email's `@`). */
const holdsCanary = (text: string | null | undefined, canary: string): boolean =>
  typeof text === 'string' && (text.includes(canary) || text.includes(encodeURIComponent(canary)))

/** The exchange's own request carried the canary (path, query, body or any header value): a response echo is reflection. */
const requestCarried = (fact: Readonly<HostExchangeFact>, canary: string): boolean =>
  holdsCanary(fact.pathAndQuery, canary) ||
  holdsCanary(fact.rawRequestBody, canary) ||
  Object.values(fact.requestHeaders).some(v => holdsCanary(v, canary))

const responseCarried = (fact: Readonly<HostExchangeFact>, canary: string): boolean =>
  holdsCanary(fact.rawResponseBody, canary) ||
  Object.values(fact.responseHeaders).some(v => holdsCanary(v, canary))

/**
 * M7a reflection-safe host canary sweep. On a reject whose direct probe was denied (`401` / `403` / `404`), scan the
 * run fact log for prober (principal_a) exchanges whose RESPONSE carried a canary the cross-tenant owner (principal_b)
 * sent this round, strictly excluding every exchange whose own request carried that canary (an echo of the prober's
 * own input is reflection, never a cross-tenant read, and surfacing it would coach a reflection loop). Each hit renders
 * as `canary_seen_in=<exchangeId> #step METHOD masked-path -> status` (`#step` the round step, else `#run-seq:<seq>`
 * for a run-wide fact); the canary itself renders only as its `<class:length>` shape. One line per canary.
 */
function canarySweepLines(
  exchanges: readonly RecordedProveExchange[],
  evidence: ProveEvidenceBinding,
): string[] {
  const probe = probeExchangeOf(exchanges)
  const factLog = evidenceFactLog(evidence)
  if (!probe || !factLog || !DENIED_PROBE_STATUSES.has(probe.status)) return []
  const canaries = ownerCanariesOf(exchanges, probe)
  if (canaries.size === 0) return []
  const stepOf = new Map(exchanges.map((ex, i) => [ex.exchangeId, i + 1]))
  const facts = factLog.orderedExchanges().filter(f => f.actor === probe.actorPersona)
  return [...canaries].flatMap(([canary, owner]) => {
    let reflections = 0
    const seen: string[] = []
    for (const fact of facts) {
      if (!responseCarried(fact, canary)) continue
      if (requestCarried(fact, canary)) {
        reflections += 1
        continue
      }
      const step = stepOf.get(fact.exchangeId)
      const path = maskedPathOf(fact.pathAndQuery.split('?', 1)[0]!)
      seen.push(
        `canary_seen_in=${fact.exchangeId} ${step !== undefined ? `#${step}` : `#run-seq:${fact.seq}`} ` +
          `${fact.method} ${path} -> ${fact.status ?? 'no-status'}`,
      )
    }
    if (seen.length === 0) return []
    const excluded = reflections > 0 ? ` (${reflections} reflection exchange(s) excluded)` : ''
    return [
      `canary sweep: probe ${probe.actorPersona} denied ${probe.status}, yet ${owner}'s canary ` +
        `${tokenShapeOf(canary)} reached ${probe.actorPersona} un-requested: ${seen.join('; ')}${excluded}`,
    ]
  })
}

/** The setup-level detail lines keyed by the reject's code / failed stage. */
function stageDetailLines(input: ProveRejectionDetailInput): readonly string[] {
  const { result, exchanges } = input
  if (result.reasonCode === GRANT_CONTAMINATION_CODE) {
    return grantContaminationLines(result, exchanges, input.evidence)
  }
  if (result.failedStage?.startsWith(GUARD_ANCHOR_STAGE_PREFIX)) {
    return nearestVerifiedGuardLines(input.guardAnchors, exchanges)
  }
  if (result.reasonCode === QUERY_DIFF_TRUE_DIVERGED_CODE) return queryDiffShapeLines(exchanges)
  switch (result.failedStage) {
    case 'file_boundary':
      return fileBoundaryArmLines(exchanges)
    case 'control_legitimacy':
      return controlArmLines(exchanges)
    case 'oob_custody':
      return oobBindingLines(exchanges)
    case 'terminal_oracle':
      return result.reasonCode === ORACLE_DISAGREEMENT_CODE ? terminalArmLines(exchanges) : []
    default:
      return []
  }
}

/** The rejecting round's secret-free detail lines (empty when the reject carries no setup-level detail). */
export function proveRejectionDetailOf(input: ProveRejectionDetailInput): readonly string[] {
  return [...stageDetailLines(input), ...canarySweepLines(input.exchanges, input.evidence)]
}
