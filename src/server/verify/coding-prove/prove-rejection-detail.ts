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
 *     veto (the verdict pivots, `prove-next-move.ts`);
 *   - `guard_anchor_*` binding stages: the probe operation's nearest host-VERIFIED route guard (`relPath:line`, symbol,
 *     required role) from the mounted guard-anchor port, else the resolver's unresolved reason;
 *   - `true_not_baseline_equivalent` (query differential): baseline vs true-arm status / body length / JSON key shape;
 *   - a `file_boundary` stage reject: every registry arm's method, masked path and status (non-2xx with a masked,
 *     `redact()`ed body snippet), so an arm-method mismatch or a non-2xx variant is read off one line;
 *   - a `control_legitimacy` stage reject: every recorded denied-control arm's status and route parity with the probe;
 *   - an `oob_custody` stage reject: which round exchanges carried a minted handle and the host OOB binding recipe.
 * Request headers (credentials) are never read. Each line is clipped by the diagnostic renderer's console line budget.
 */
import { buildOracleFactGraph, oracleFactId } from '../../kernel/oracles/tenancy-visibility.ts'
import { redact } from '../../redact.ts'
import { GUARD_ANCHOR_STAGE_PREFIX } from '../leads/reject-lattice.ts'
import { walkJsonBfs } from '../inline/live-tenancy-baseline-helpers.ts'
import {
  ORACLE_SPEC_REGISTRY,
  type ProveSettlementKind,
  ROUTE_ORACLE_SPECS,
} from './oracle-spec-registry.ts'
import { clipUtf8, PROVE_SCRIPT_IO_BUDGETS } from './prove-io-budgets.ts'
import { runWideGrantIdsOf } from './prove-next-move.ts'
import { toRbacExchange } from './prove-exchange-views.ts'
import type { ProveGuardAnchorPort } from './prove-host-core.ts'
import { evidenceFactLog, type ProveEvidenceBinding } from './prove-host-ports.ts'
import {
  probeExchangeOf,
  type RecordedProveExchange,
  type RejectedRoundResult,
} from './prove-rejection-diagnostics.ts'

/** The kernel reject of a share/grant (or victim-issued handle) that reached the attacker inside the proof window. */
const GRANT_CONTAMINATION_CODE = 'intervening_share_or_grant'
/** The query-differential kernel reject of a true arm that is not structurally baseline-equivalent. */
const QUERY_DIFF_TRUE_DIVERGED_CODE = 'true_not_baseline_equivalent'

export interface ProveRejectionDetailInput {
  readonly result: RejectedRoundResult
  /** The rejecting round's host-recorded exchanges (step numbers are 1-based indexes into this list). */
  readonly exchanges: readonly RecordedProveExchange[]
  readonly guardAnchors: ProveGuardAnchorPort
  /** The run fact log binding: resolves a named grant recorded outside this round (`unbound`: none to resolve). */
  readonly evidence: ProveEvidenceBinding
}

/**
 * Charset class + length of a token-shaped value (`<uuid:36>`, `<hex:32>`, `<dotted3:180>`), never the value itself;
 * `null` for short / spaced / digit-free short values (path words, enum literals) that are not opaque tokens.
 */
function tokenShapeOf(value: string): string | null {
  if (value.length < 8 || /\s/.test(value) || (!/\d/.test(value) && value.length < 16)) return null
  const cls = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(value)
    ? 'uuid'
    : /^[\w-]+\.[\w-]+\.[\w-]+$/.test(value)
      ? 'dotted3'
      : /^\d+$/.test(value)
        ? 'digits'
        : /^[0-9a-f]+$/i.test(value)
          ? 'hex'
          : /^[\w-]+$/.test(value)
            ? 'base64url'
            : 'opaque'
  return `<${cls}:${value.length}>`
}

/** The request path with every token-shaped (raw, still %-encoded) segment masked to its shape. */
const maskedPathOf = (path: string): string =>
  path
    .split('/')
    .map(seg => tokenShapeOf(seg) ?? seg)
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
  const named = new Set((result.hint ?? '').split(/[\s,;()'"`]+/))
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
  const runWide = runWideGrantIdsOf(result.hint)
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
 * A secret-free response snippet: markup dropped (`[^<>]` keeps the scan linear), whitespace collapsed, every token-
 * shaped word masked to its shape, then credential-shape `redact()`. The input is pre-clipped to the console line
 * budget; the diagnostic renderer clips (and counts) the full line.
 */
function reasonSnippetOf(ex: RecordedProveExchange): string {
  const body = clipUtf8(ex.responseBody, PROVE_SCRIPT_IO_BUDGETS.consoleLineBytes)
  const words = body.text
    .replace(/<[^<>]*>/g, ' ')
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
        "control arm: none recorded with a denied-control role tag (role:'control' or the family's control role)",
      ]
}

/** Which round exchanges carried a minted handle (the probe in particular) plus the host OOB binding recipe. */
function oobBindingLines(exchanges: readonly RecordedProveExchange[]): string[] {
  const carriers = exchanges.flatMap((ex, i) => (ex.usedHandles.length > 0 ? [`#${i + 1}`] : []))
  const probe = probeExchangeOf(exchanges)
  return [
    `oob binding: minted-handle carriers [${carriers.join(', ')}]; probe ` +
      `${probe && probe.usedHandles.length > 0 ? 'carries' : 'does NOT carry'} a minted handle. Bind the callback: ` +
      "const u = kovo.mint('oobCanary', { carrier }) sent verbatim in the role:'probe' request (inert twin " +
      "role:'control')",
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
      `cite it via --guard-anchor ${res.anchor} or kovo.bind({ guardAnchor: '${res.anchor}' })`,
  ]
}

/** The rejecting round's secret-free detail lines (empty when the reject carries no setup-level detail). */
export function proveRejectionDetailOf(input: ProveRejectionDetailInput): readonly string[] {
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
    default:
      return []
  }
}
