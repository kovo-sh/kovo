/**
 * The model-facing output of one `kovo-run` explore round: the compact `[r<N>]` table (`renderExploreRun`) plus the
 * a compact artifact footer pointing at what the round left on disk (its archived
 * exchange bodies `exchanges/r<N>-e<M>.body`, the run-shared browser wire index, the page-bundle index and the plane
 * README), or — with `kovo-run --json` — the same facts as ONE JSON document a `| jq` filter can address.
 *
 * `[matrix-hit]`: every `leaked` / `leaked_same_tenant_peer` cell of a `kovo.matrix` result the round returned becomes
 * one copy-paste `kovo-run --prove ... --from r<N> --cell <persona>@<rowId>` line (one-cell replay). The returned value
 * is script data, so a cell renders only when its `probeExchangeId` is one of THIS round's host-recorded exchanges sent
 * by that same persona; any other cell is counted unbound and never rendered (fail closed, never a model claim).
 *
 * Auto-matrix: every admitted planted owner readback the host settled for the round (`prove-explore-auto-matrix.ts`)
 * renders by its route and owner (never its raw URL): `[auto-matrix-confirmed]` for a kernel-confirmed two-round proof,
 * else one `auto_matrix:` line (kernel reason + the sweep's grouped note) and, when a sweep cell leaked on the wire, a
 * `[matrix-hit]` line whose copy-paste command replays this round (its owner readback re-triggers the proof sweep).
 *
 * Auto refused-then-done: every candidate the host filed with the kernel for the round (`prove-auto-refused-then-done.ts`)
 * renders one line by route, actor and readback persona: `[auto-refused-then-done-confirmed]` for a persisted finding,
 * else `auto_refused_then_done:` with the kernel / FindingSink code.
 *
 * Auto-settle: the worker's plan of the round's `kovo.diff` reading (`kovo-run-auto-settle.ts`) renders one line:
 * `[auto-settle]` + the exact `--prove ... --from r<N>` command a promotion runs now (its verdict follows the round's
 * output; with `--json` as a second JSON document of the stream), else `auto_settle:` with the bail / repeat / abort
 * fact or, fail closed, the ambiguous reading's copy-paste candidate override list.
 */
import { existsSync } from 'node:fs'
import { join, posix } from 'node:path'
import { WIRE_INDEX_FILE } from '../../boundary/browser/har-scratch-sink.ts'
import type {
  ExploreAutoMatrixRow,
  ExploreAutoMatrixWitness,
} from '../../core/ports/explore-auto-matrix.ts'
import type {
  AutoRefusedThenDoneRow,
  ExploreScriptOutcome,
  RoundHarArtifact,
} from '../../core/ports/kovo-scan-runtime.ts'
import { assertNever } from '../../run-status.ts'
import {
  AUTO_MATRIX_NO_WIRE_LEAK,
  exploreAutoMatrixReplayOf,
} from '../../verify/coding-prove/prove-explore-auto-matrix.ts'
import type { ProveExploreExchange } from '../../verify/coding-prove/prove-explore.ts'
import {
  SHARED_BUNDLES_INDEX_FILE,
  SHARED_BUNDLES_SUBDIR,
} from '../../verify/coding-prove/prove-shared-plane.ts'
import type { AutoSettleCandidate } from '../../core/ports/explore-auto-settle.ts'
import type { AutoSettlePlan } from './kovo-run-auto-settle.ts'
import { cleanupWarningsKey, renderCleanupWarningLine } from './kovo-run-cleanup-warnings.ts'
import { renderExploreRun } from './kovo-run-render.ts'
import type { RunSharedPlane } from './run-artifacts.ts'
import { SHARED_PLANE_README_FILE } from './shared-plane-readme.ts'

interface ExploreArtifacts {
  /** Container glob of this round's archived bodies (`<exchangesDir>/r<N>-e*.body`); absent when none archived. */
  readonly bodies?: string
  /** Browser frames the round captured and the wire index they were appended to. */
  readonly browser?: { readonly exchanges: number; readonly wireIndex: string }
  /** The run-shared page-bundle index (present once any round archived a bundle). */
  readonly bundlesIndex?: string
  /** The round's DevTools HAR 1.2 (`jq '.log.entries[]'`), or the code its write failed with. */
  readonly har?: RoundHarArtifact
  readonly readme: string
}

/** The read-matrix leak statuses (`kovo.matrix` read cells) a one-cell `tenancy_canary` replay settles. */
type MatrixLeakStatus = 'leaked' | 'leaked_same_tenant_peer'

/** One host-bound read-matrix leak cell of an explore round: the `--cell` its proof replays. */
interface ExploreMatrixHit {
  readonly persona: string
  readonly rowId: string
  readonly status: MatrixLeakStatus
  readonly probeExchangeId: string
  /** 1-based row of the probe exchange in the round's `[r<N>]` table. */
  readonly row: number
}

/** The round's host-bound matrix leak cells (deduplicated by cell) and the count of cells that failed the binding. */
interface ExploreMatrixHits {
  readonly hits: readonly ExploreMatrixHit[]
  readonly unbound: number
}

/** Both read-matrix forms (planted rows, disposable read) settle through the cross-tenant read oracle's read mode. */
const MATRIX_READ_PROVE = 'kovo-run --prove tenancy_canary --mode read'

const isLeakStatus = (v: unknown): v is MatrixLeakStatus =>
  v === 'leaked' || v === 'leaked_same_tenant_peer'

const isRecord = (v: unknown): v is Readonly<Record<string, unknown>> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

/** ASCII letters / digits and the punctuation a POSIX shell word passes through unquoted. */
const isShellInert = (c: string): boolean =>
  (c >= 'a' && c <= 'z') ||
  (c >= 'A' && c <= 'Z') ||
  (c >= '0' && c <= '9') ||
  '_.:=@/,+%-'.includes(c)

/** One argv word as the `kovo-run` shell reads it: bare when shell-inert, else single-quoted. */
const shellWord = (w: string): string =>
  w !== '' && [...w].every(isShellInert) ? w : `'${w.replaceAll("'", `'\\''`)}'`

/** The narrowed one-cell proof command of a matrix hit. */
const matrixHitProveOf = (id: string, hit: Pick<ExploreMatrixHit, 'persona' | 'rowId'>) =>
  `${MATRIX_READ_PROVE} --from ${id} --cell ${shellWord(`${hit.persona}@${hit.rowId}`)}`

/**
 * Walk the round's returned value (iteratively: a bounded JSON projection) for `kovo.matrix` results (`{ cells: [...] }`)
 * and keep each leak cell whose probe exchange this round recorded for that persona.
 */
export function exploreMatrixHitsOf(out: ExploreScriptOutcome): ExploreMatrixHits {
  const rows = new Map(out.exchanges.map((ex, i) => [ex.exchangeId, { ex, row: i + 1 }]))
  const hits = new Map<string, ExploreMatrixHit>()
  let unbound = 0
  const stack: unknown[] = [out.returnValue]
  while (stack.length > 0) {
    const v = stack.pop()
    if (Array.isArray(v)) stack.push(...v)
    if (!isRecord(v)) continue
    stack.push(...Object.values(v))
    for (const cell of Array.isArray(v['cells']) ? v['cells'] : []) {
      if (!isRecord(cell) || !isLeakStatus(cell['status'])) continue
      const { persona, rowId, probeExchangeId } = cell
      const bound = typeof probeExchangeId === 'string' ? rows.get(probeExchangeId) : undefined
      if (
        typeof persona !== 'string' ||
        typeof rowId !== 'string' ||
        bound?.ex.persona !== persona
      ) {
        unbound += 1
        continue
      }
      const key = `${persona}@${rowId}`
      if (!hits.has(key))
        hits.set(key, {
          persona,
          rowId,
          status: cell['status'],
          probeExchangeId: bound.ex.exchangeId,
          row: bound.row,
        })
    }
  }
  return { hits: [...hits.values()], unbound }
}

/** `[matrix-hit] <persona>@<rowId> <status> probe #<row>=<exchangeId> -> <one-cell prove command>`. */
const renderMatrixHit = (id: string, h: ExploreMatrixHit): string =>
  `[matrix-hit] ${h.persona}@${h.rowId} ${h.status} probe #${h.row}=${h.probeExchangeId} -> ` +
  matrixHitProveOf(id, h)

/**
 * The `auto_matrix:` line of a rejected row: its verdict + the sweep's grouped note. A clean sweep (no wire leak)
 * never reached the kernel, so it renders as the host's pre-kernel verdict, never a kernel rejection.
 */
function rejectedLine(head: string, reasonCode: string, w: ExploreAutoMatrixWitness): string {
  const verdict =
    reasonCode === AUTO_MATRIX_NO_WIRE_LEAK ? `host=${reasonCode}` : `kernel=rejected:${reasonCode}`
  const line = `auto_matrix: ${head} ${verdict}`
  switch (w.kind) {
    case 'wire_leak_unconfirmed':
    case 'no_wire_leak':
      return `${line} | ${w.note}`
    case 'sweep_absent':
      return line
    default:
      return assertNever(w, 'ExploreAutoMatrixWitness')
  }
}

/** The model-facing lines of one auto-matrix row of round `id`. */
function renderAutoMatrixRow(id: string, row: ExploreAutoMatrixRow): readonly string[] {
  const head = `${row.endpoint} owner=${row.owner}`
  const v = row.verdict
  switch (v.kind) {
    case 'confirmed':
      return [`[auto-matrix-confirmed] ${head} receipt=${v.receiptId}`]
    case 'rejected': {
      const line = rejectedLine(head, v.reasonCode, v.witness)
      if (v.witness.kind !== 'wire_leak_unconfirmed') return [line]
      return [line, `[matrix-hit] ${head} leaked -> ${exploreAutoMatrixReplayOf(id)}`]
    }
    case 'pending':
      return [`auto_matrix: ${head} unsettled -> ${exploreAutoMatrixReplayOf(id)}`]
    case 'deferred':
      return [`auto_matrix: ${head} deferred (${v.reason}): a later explore read re-offers it`]
    default:
      return assertNever(v, 'ExploreAutoMatrixVerdict')
  }
}

/** The one model-facing line of an auto refused-then-done row (never its canary or raw URL). */
function renderAutoRefusedThenDoneRow(row: AutoRefusedThenDoneRow): string {
  const head = `${row.endpoint} actor=${row.actor} readback=${row.readbackPersona}`
  const v = row.verdict
  switch (v.kind) {
    case 'persisted':
      return `[auto-refused-then-done-confirmed] ${head} finding=${v.findingId}`
    case 'kernel_confirmed':
      return `auto_refused_then_done: ${head} kernel=confirmed unpersisted`
    case 'sink_refused':
      return `auto_refused_then_done: ${head} kernel=confirmed sink_refused:${v.reasonCode}`
    case 'rejected': {
      const w = v.witness
      const stage = w.kind === 'kernel_verdict' ? 'kernel' : 'quiesce'
      const ids = `denied=${w.deniedId} replay=${w.replayId} readback=${w.readbackId}`
      return `auto_refused_then_done: ${head} ${stage}=rejected:${v.rejectedBy} ${ids}`
    }
    default:
      return assertNever(v, 'AutoRefusedThenDoneVerdict')
  }
}

/** The copy-paste proof command of one auto-settle candidate, replaying round `id`. */
const autoSettleProveOf = (id: string, c: AutoSettleCandidate): string =>
  `kovo-run --prove ${shellWord(c.oracle)} --mode ${shellWord(c.mode)} --op ${shellWord(c.op)} --from ${id}`

/** The model-facing lines of a round's auto-settle plan (`[]`: the round made no settle-relevant `kovo.diff`). */
export function renderAutoSettlePlan(id: string, plan: AutoSettlePlan): readonly string[] {
  switch (plan.kind) {
    case 'none':
      return []
    case 'bail_denied': {
      const { op, probe, status } = plan.settle
      return [
        `auto_settle: bail_denied ${op} probe=${probe} status=${status} (explore round only, no proof round)`,
      ]
    }
    case 'promote': {
      const { match: m } = plan.settle
      const head = `[auto-settle] ${m.op} control=${m.control} probe=${m.probe} 2xx`
      return [`${head} -> ${autoSettleProveOf(id, plan.settle)}`]
    }
    case 'already_promoted':
      return [
        `auto_settle: ${plan.settle.op} already promoted once as ${plan.settle.oracle} --mode ${plan.settle.mode}; ` +
          `explicit replay: ${autoSettleProveOf(id, plan.settle)}`,
      ]
    case 'aborted':
      return [`auto_settle: ${plan.settle.op} not promoted: the run was aborted`]
    case 'held_destructive': {
      const { match: m, cause } = plan.settle
      const why =
        cause === 'cleanup_warnings'
          ? 'an afterEach restore of this round failed'
          : 'this round wrote state no kovo.diff victimSetup created'
      return [
        `auto_settle: held ${m.op} control=${m.control} probe=${m.probe} 2xx: ${why}, and a proof replays the ` +
          'script twice more; not promoted. Create the mutated object in victimSetup (or fix the restore), ' +
          `or replay explicitly: ${autoSettleProveOf(id, plan.settle)}`,
      ]
    }
    case 'ambiguous': {
      const { diffCalls, matches, candidates } = plan.settle
      const ops = matches.map(m => `${m.op} control=${m.control} probe=${m.probe} 2xx`).join('; ')
      const why =
        diffCalls > 1
          ? `${diffCalls} kovo.diff calls in one round (one diff per round auto-settles)`
          : `${candidates.length} registry (oracle, mode) fit`
      const head = `auto_settle: ambiguous ${ops}: ${why}; not promoted`
      // No registry fit: no concrete proof command to cite (never a placeholder `--prove` line).
      if (candidates.length === 0) return [head]
      return [
        `${head}, pass one explicitly:`,
        ...candidates.map(c => `  ${autoSettleProveOf(id, c)}`),
      ]
    }
    default:
      return assertNever(plan, 'AutoSettlePlan')
  }
}

/** JSON view of a round's auto-settle plan: the plan kind, the reading's raw facts and its proof command(s). */
function autoSettleJson(id: string, plan: AutoSettlePlan) {
  if (plan.kind === 'none') return { plan: plan.kind }
  const { kind: reading, ...facts } = plan.settle
  const prove =
    plan.settle.kind === 'ambiguous'
      ? plan.settle.candidates.map(c => autoSettleProveOf(id, c))
      : plan.settle.kind === 'promote' || plan.settle.kind === 'held_destructive'
        ? [autoSettleProveOf(id, plan.settle)]
        : []
  return { plan: plan.kind, reading, ...facts, prove }
}

/** JSON view of an auto refused-then-done row: the verdict kind + its code / finding id (no receipt body). */
const autoRefusedThenDoneJson = ({ verdict: v, ...row }: AutoRefusedThenDoneRow) => ({
  ...row,
  verdict: v.kind === 'kernel_confirmed' ? { kind: v.kind } : v,
})

function artifactsOf(
  id: string,
  out: ExploreScriptOutcome,
  plane: RunSharedPlane,
): ExploreArtifacts {
  const exchanges: readonly ProveExploreExchange[] = out.exchanges
  const archived = exchanges.find(ex => ex.archive !== undefined)
  const bundlesHost = join(plane.hostDir, SHARED_BUNDLES_SUBDIR, SHARED_BUNDLES_INDEX_FILE)
  const shown = (...parts: string[]): string => posix.join(plane.mountedAt, ...parts)
  return {
    ...(archived?.archive
      ? { bodies: posix.join(posix.dirname(archived.archive.artifact), `${id}-e*.body`) }
      : {}),
    ...(out.browserExchanges > 0
      ? { browser: { exchanges: out.browserExchanges, wireIndex: shown(WIRE_INDEX_FILE) } }
      : {}),
    ...(existsSync(bundlesHost)
      ? { bundlesIndex: shown(SHARED_BUNDLES_SUBDIR, SHARED_BUNDLES_INDEX_FILE) }
      : {}),
    ...(out.roundHar ? { har: out.roundHar } : {}),
    readme: shown(SHARED_PLANE_README_FILE),
  }
}

function harFooterOf(har: RoundHarArtifact): string {
  switch (har.kind) {
    case 'written':
      return `har ${har.path} (${har.entries} entries)`
    case 'write_failed':
      return `har write_failed:${har.code}`
    default:
      return assertNever(har, 'RoundHarArtifact')
  }
}

function renderArtifactFooter(a: ExploreArtifacts): string {
  const parts = [
    a.bodies ? `bodies ${a.bodies}` : '',
    a.browser ? `browser ${a.browser.exchanges} exchange(s) -> ${a.browser.wireIndex}` : '',
    a.bundlesIndex ? `bundles ${a.bundlesIndex}` : '',
    a.har ? harFooterOf(a.har) : '',
    `plane ${a.readme}`,
  ]
  return `artifacts: ${parts.filter(Boolean).join(' · ')}`
}

/** The explore round as the model sees it: the `[r<N>]` table + footers, or (`json`) one JSON document. */
export function renderExploreOutput(
  id: string,
  out: ExploreScriptOutcome,
  plane: RunSharedPlane,
  json: boolean,
  matrix: ExploreMatrixHits,
  autoSettle: AutoSettlePlan,
): string {
  const artifacts = artifactsOf(id, out, plane)
  if (json) {
    const rows: readonly ProveExploreExchange[] = out.exchanges
    const exchanges = rows.map((ex, i) => ({
      n: i + 1,
      exchangeId: ex.exchangeId,
      persona: ex.persona,
      method: ex.method,
      path: ex.path,
      status: ex.status,
      bytes: ex.bytes,
      preview: ex.preview,
      ...(ex.redirectCanaryOrigin ? { redirectCanaryOrigin: ex.redirectCanaryOrigin } : {}),
      ...(ex.foreignCanaryHits ? { foreignCanaryHits: ex.foreignCanaryHits } : {}),
      ...(ex.archive
        ? {
            body: {
              path: ex.archive.artifact,
              contentType: ex.archive.contentType,
              bytes: ex.archive.bodyBytes,
              bodyTruncated: ex.archive.bodyTruncated,
            },
          }
        : {}),
      ...(ex.archiveError ? { archiveError: ex.archiveError } : {}),
    }))
    const doc = {
      ...cleanupWarningsKey(out.cleanupWarnings),
      id,
      ok: out.ok,
      exchanges,
      console: out.consoleLines,
      notes: out.notes,
      ...(out.returnValue !== undefined ? { return: out.returnValue } : {}),
      ...(out.error ? { error: out.error } : {}),
      ...(matrix.hits.length > 0
        ? { matrixHits: matrix.hits.map(h => ({ ...h, prove: matrixHitProveOf(id, h) })) }
        : {}),
      ...(out.autoMatrix ? { autoMatrix: out.autoMatrix.map(({ url: _url, ...row }) => row) } : {}),
      ...(out.autoRefusedThenDone
        ? { autoRefusedThenDone: out.autoRefusedThenDone.map(autoRefusedThenDoneJson) }
        : {}),
      ...(autoSettle.kind !== 'none' ? { autoSettle: autoSettleJson(id, autoSettle) } : {}),
      artifacts,
    }
    return JSON.stringify(doc, null, 2)
  }
  const table = renderExploreRun(id, out)
  const hitLines = [
    ...matrix.hits.map(h => renderMatrixHit(id, h)),
    ...(out.autoMatrix ?? []).flatMap(row => renderAutoMatrixRow(id, row)),
    ...(out.autoRefusedThenDone ?? []).map(renderAutoRefusedThenDoneRow),
    ...renderAutoSettlePlan(id, autoSettle),
  ]
  const cleanup = (out.cleanupWarnings ?? []).map(renderCleanupWarningLine)
  return [...cleanup, table, ...hitLines, renderArtifactFooter(artifacts)].join('\n')
}
