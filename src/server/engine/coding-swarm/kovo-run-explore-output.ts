/**
 * The model-facing output of one `kovo-run` explore round: the compact `[r<N>]` table (`renderExploreRun`) plus the
 * a compact artifact footer pointing at what the round left on disk (its archived
 * exchange bodies `exchanges/r<N>-e<M>.body`, the run-shared browser wire index, the page-bundle index and the plane
 * README), or — with `kovo-run --json` — the same facts as ONE JSON document a `| jq` filter can address.
 *
 * Diff settle: the host's reading of the round's `kovo.diff` (`prove-auto-settle.ts`) renders as raw facts only — the
 * host never replays a round on its own. A cross-principal `2xx` with one registry fit cites the exact
 * `kovo-run --prove ... --from r<N>` command to run; a held fit cites it beside why a replay would re-mutate state;
 * an ambiguous reading lists its copy-paste candidate commands (none when no registry mode fits); a refused probe
 * renders its bail. With `--json` the same facts ride the `diffSettle` key.
 *
 * Prior: one `prior:` line per operation of the round the run had already drawn an answer on (JSON: `prior`), naming each
 * earlier persona, status and worker round. Raw facts of THIS new output only: no earlier output is ever rewritten.
 *
 * Target logs: a round whose `kovo.targetLogs` is bound and that saw a 5xx or an empty-body 422 renders ONE `hint:`
 * line pointing at the redacted log read (JSON: `hint`); a clean round or an unbound reader renders none.
 */
import { existsSync } from 'node:fs'
import { join, posix } from 'node:path'
import { WIRE_INDEX_FILE } from '../../boundary/browser/har-scratch-sink.ts'
import type {
  ExplorePriorRow,
  ExplorePriorSighting,
  ExploreScriptOutcome,
  RoundHarArtifact,
} from '../../core/ports/kovo-scan-runtime.ts'
import { assertNever } from '../../run-status.ts'
import type { ProveExploreExchange } from '../../verify/coding-prove/prove-explore.ts'
import { renderForeignCanaryHit } from '../../verify/coding-prove/prove-explore-foreign-canary.ts'
import {
  SHARED_BUNDLES_INDEX_FILE,
  SHARED_BUNDLES_SUBDIR,
} from '../../verify/coding-prove/prove-shared-plane.ts'
import type {
  AutoSettleCandidate,
  CrossPrincipalMatch,
  ExploreAutoSettle,
} from '../../core/ports/explore-auto-settle.ts'
import { cleanupWarningsKey, renderCleanupWarningLine } from './kovo-run-cleanup-warnings.ts'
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

/** ASCII letters / digits and the punctuation a POSIX shell word passes through unquoted. */
const isShellInert = (c: string): boolean =>
  (c >= 'a' && c <= 'z') ||
  (c >= 'A' && c <= 'Z') ||
  (c >= '0' && c <= '9') ||
  '_.:=@/,+%-'.includes(c)

/** One argv word as the `kovo-run` shell reads it: bare when shell-inert, else single-quoted. */
const shellWord = (w: string): string =>
  w !== '' && [...w].every(isShellInert) ? w : `'${w.replaceAll("'", `'\\''`)}'`

/** The copy-paste proof command of one diff-settle candidate, replaying round `id`. */
const diffSettleProveOf = (id: string, c: AutoSettleCandidate): string =>
  `kovo-run --prove ${shellWord(c.oracle)} --mode ${shellWord(c.mode)} --op ${shellWord(c.op)} --from ${id}`

const matchFactOf = (m: CrossPrincipalMatch): string =>
  `${m.op} control=${m.control} probe=${m.probe} 2xx`

/** The model-facing lines of a round's `kovo.diff` reading (`[]`: the round made no settle-relevant `kovo.diff`). */
export function renderDiffSettle(id: string, settle: ExploreAutoSettle): readonly string[] {
  switch (settle.kind) {
    case 'none':
      return []
    case 'bail_denied': {
      const { op, probe, status } = settle
      return [
        `diff_settle: bail_denied ${op} probe=${probe} status=${status} (refused: nothing to prove)`,
      ]
    }
    case 'promote':
      return [
        `diff_settle: ${matchFactOf(settle.match)}; one registry fit, prove it: ${diffSettleProveOf(id, settle)}`,
      ]
    case 'held_destructive': {
      const why =
        settle.cause === 'cleanup_warnings'
          ? 'an afterEach restore of this round failed'
          : 'this round wrote state no kovo.diff victimSetup created'
      return [
        `diff_settle: held ${matchFactOf(settle.match)}: ${why}, and a proof replays the script twice more. ` +
          'Create the mutated object in victimSetup (or fix the restore), ' +
          `or replay explicitly: ${diffSettleProveOf(id, settle)}`,
      ]
    }
    case 'ambiguous': {
      const { diffCalls, matches, candidates } = settle
      const ops = matches.map(matchFactOf).join('; ')
      const why =
        diffCalls > 1
          ? `${diffCalls} kovo.diff calls in one round`
          : `${candidates.length} registry (oracle, mode) fit`
      const head = `diff_settle: ambiguous ${ops}: ${why}`
      // No registry fit: no concrete proof command to cite (never a placeholder `--prove` line).
      if (candidates.length === 0) return [head]
      return [
        `${head}; pass one explicitly:`,
        ...candidates.map(c => `  ${diffSettleProveOf(id, c)}`),
      ]
    }
    default:
      return assertNever(settle, 'ExploreAutoSettle')
  }
}

/** JSON view of a round's `kovo.diff` reading: the reading's raw facts and its proof command(s). */
function diffSettleJson(id: string, settle: ExploreAutoSettle) {
  const { kind: reading, ...facts } = settle
  const prove =
    settle.kind === 'ambiguous'
      ? settle.candidates.map(c => diffSettleProveOf(id, c))
      : settle.kind === 'promote' || settle.kind === 'held_destructive'
        ? [diffSettleProveOf(id, settle)]
        : []
  return { reading, ...facts, prove }
}

const TARGET_LOGS_HINT =
  "hint: opaque 5xx/422 in this round; inspect redacted logs via await kovo.targetLogs({ since: 'round' })"

/** The round's one opaque-failure hint: `kovo.targetLogs` is bound and an exchange answered 5xx or an empty 422. */
function targetLogsHintOf(out: ExploreScriptOutcome): readonly string[] {
  if (out.targetLogs !== 'bound') return []
  const opaque = out.exchanges.some(ex => ex.status >= 500 || (ex.status === 422 && ex.bytes === 0))
  return opaque ? [TARGET_LOGS_HINT] : []
}

const priorSightingOf = (s: ExplorePriorSighting): string =>
  `${s.persona} ${s.status} ${s.workerId}:${s.roundId}${s.universe === 'fork' ? ' fork' : ''}`

/** `prior: GET /api/b (member 403 w1:r1, owner 200 root:prove-r1)`: one line per operation drawn before this round. */
const renderPrior = (rows: readonly ExplorePriorRow[]): readonly string[] =>
  rows.map(r => `prior: ${r.op} (${r.sightings.map(priorSightingOf).join(', ')})`)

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

const oneLine = (s: string): string => s.replace(/\s+/g, ' ').trim()

/** Every line break a target- or script-authored string can carry (CR / LF, VT / FF, NEL, Unicode LS / PS). */
// @syntactic-regex: lexer ECMA-262 §12.3 LineTerminator + VT / FF / NEL — never a semantic match.
const LINE_BREAK = /\r\n|[\n\r\v\f\u0085\u2028\u2029]/

/**
 * One untrusted multiline text under a host label: its first line follows `head` and EVERY continuation line carries
 * `indent`, so response or script text can never forge a column-0 host line (`[r<N>] ...`, `error:`, `ids:`).
 */
function indentedLines(head: string, text: string, indent: string): string[] {
  const [first = '', ...rest] = text.split(LINE_BREAK)
  return [`${head}${first}`, ...rest.map(line => `${indent}${line}`)]
}

/** `body: <container path> <content type> <N> B [truncated]` for an archived exchange (or its write failure). */
function archiveLineOf(ex: ProveExploreExchange): string | undefined {
  const a = ex.archive
  if (a) {
    const parts = [a.artifact, a.contentType || 'unknown-type', `${a.bodyBytes} B`]
    return `body: ${[...parts, a.bodyTruncated ? 'bodyTruncated' : ''].filter(Boolean).join(' ')}`
  }
  return ex.archiveError ? `body: archive failed (${ex.archiveError})` : undefined
}

/** One `[foreign-canary-hit: ...]` line per full-body hit of another persona's owned canary (past the preview clip). */
function foreignCanaryLinesOf(ex: ProveExploreExchange): string[] {
  return (ex.foreignCanaryHits ?? []).map(hit => `   ${renderForeignCanaryHit(hit)}`)
}

/** Explore round as a compact table: `[r<N>]` header, notes, one line per exchange, console, return value. */
export function renderExploreRun(scriptId: string, out: ExploreScriptOutcome): string {
  const n = out.exchanges.length
  const lines = [`[${scriptId}] explore ${out.ok ? 'ok' : 'failed'}: ${n} exchange(s)`]
  // Host notes lead the evidence: a spilled result's inline head still shows them.
  if (out.notes.length > 0) {
    const noteText = (x: (typeof out.notes)[number]) =>
      `${x.label}${x.detail ? `: ${x.detail}` : ''}`
    lines.push('notes:', ...out.notes.flatMap(x => indentedLines('  ', noteText(x), '    ')))
  }
  out.exchanges.forEach((ex, i) => {
    const snippet = oneLine(ex.preview)
    const to = ex.redirectLocationTemplate
    const location = to === undefined ? '' : ` Location: ${oneLine(to)}`
    const row = `${ex.persona} ${ex.method} ${ex.path} -> ${ex.status} (${ex.bytes} B)${location}`
    lines.push(...indentedLines(`#${i + 1} `, `${row}${snippet ? ` ${snippet}` : ''}`, '   '))
    const canary = ex.redirectCanaryOrigin
    if (canary)
      lines.push(`   [redirect_canary_origin_matched] Location -> ${canary} (host-minted)`)
    lines.push(...foreignCanaryLinesOf(ex))
    const archived = archiveLineOf(ex)
    if (archived) lines.push(...indentedLines('   ', archived, '     '))
  })
  // Host exchange ids keyed by row number (`ids: #1=<exchangeId> ...`), so a later step can cite an exact exchange.
  const ids = out.exchanges.flatMap((ex, i) =>
    ex.exchangeId ? [`#${i + 1}=${ex.exchangeId}`] : [],
  )
  if (ids.length > 0) lines.push(`ids: ${ids.join(' ')}`)
  if (out.consoleLines.length > 0) {
    lines.push('console:', ...out.consoleLines.flatMap(l => indentedLines('  ', l, '  ')))
  }
  if (out.returnValue !== undefined) lines.push(`return: ${JSON.stringify(out.returnValue)}`)
  const e = out.error
  if (e) {
    const where = e.line !== undefined ? ` (line ${e.line})` : ''
    const codes = [e.errorClass, e.reasonCode].filter(Boolean).join('/')
    lines.push(...indentedLines('error: ', `${e.name}: ${e.message}${where} [${codes}]`, '  '))
  }
  return lines.join('\n')
}

/** The explore round as the model sees it: the `[r<N>]` table + footers, or (`json`) one JSON document. */
export function renderExploreOutput(
  id: string,
  out: ExploreScriptOutcome,
  plane: RunSharedPlane,
  json: boolean,
): string {
  const artifacts = artifactsOf(id, out, plane)
  const hint = targetLogsHintOf(out)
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
      ...(ex.redirectLocationTemplate === undefined
        ? {}
        : { redirectLocationTemplate: ex.redirectLocationTemplate }),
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
      ...(out.autoSettle.kind !== 'none' ? { diffSettle: diffSettleJson(id, out.autoSettle) } : {}),
      ...(hint.length > 0 ? { hint: hint[0] } : {}),
      ...(out.prior ? { prior: out.prior } : {}),
      artifacts,
    }
    return JSON.stringify(doc, null, 2)
  }
  const table = renderExploreRun(id, out)
  const hitLines = [
    ...renderDiffSettle(id, out.autoSettle),
    ...hint,
    ...renderPrior(out.prior ?? []),
  ]
  const cleanup = (out.cleanupWarnings ?? []).map(renderCleanupWarningLine)
  return [...cleanup, table, ...hitLines, renderArtifactFooter(artifacts)].join('\n')
}
