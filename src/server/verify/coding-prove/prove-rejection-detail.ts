/**
 * Secret-free rejection detail lines for a rejected `--prove` round (`layer: verify`), appended to the diagnostic so the
 * author learns WHY a setup-level reject tripped without reading raw wire data:
 *   - `intervening_share_or_grant`: the offending grant hop(s) the kernel reason names (matched by host exchange id)
 *     and the redeemer probe, each as `#step persona [roleTag] METHOD masked-path -> status carriers[...]`, where every
 *     token-shaped path segment / query value / request JSON string leaf renders only as `<charset-class:length>`; a
 *     named grant outside the round (a run-wide / earlier-round grant) resolves off the run fact log as
 *     `run-wide <exchangeId> actor METHOD masked-path -> status` (the path only, never its query or body);
 *   - `guard_anchor_*` binding stages: the probe operation's nearest host-VERIFIED route guard (`relPath:line`, symbol,
 *     required role) from the mounted guard-anchor port, else the resolver's unresolved reason.
 * Request headers (credentials) are never read. Each line is clipped by the diagnostic renderer's console line budget.
 */
import { buildOracleFactGraph, oracleFactId } from '../../kernel/oracles/tenancy-visibility.ts'
import { GUARD_ANCHOR_STAGE_PREFIX } from '../leads/reject-lattice.ts'
import { walkJsonBfs } from '../inline/live-tenancy-baseline-helpers.ts'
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
  return lines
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
  return []
}
