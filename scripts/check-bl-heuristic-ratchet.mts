#!/usr/bin/env node
/**
 * Shrink-only Bitter-Lesson heuristic ratchet over `src/server/**` (non-test `.ts`).
 *
 * Counts heuristic regex lines and frozen string/regex wordlists per subdir (the same scan as
 * `scripts/lib/bl-audit-debt.mts`, `// @syntactic-regex:`-tagged lines exempt) and fails closed when any
 * subdir exceeds `scripts/bl-heuristic-baseline.json`, printing the exact `file: delta` lines.
 *
 *   node scripts/check-bl-heuristic-ratchet.mts [--root <dir>] [--baseline <path>] [--json]
 *   node scripts/check-bl-heuristic-ratchet.mts --write-baseline   # initialize or tighten (never raise)
 *
 * `regexHits` = distinct lines hosting an AST regex definition (literal / `RegExp(...)`) or a `_RE`-named reference
 * (`BL_REGEX_AGGREGATION`), so template literals / path strings never count. `--json` adds `provenance`
 * (scan-root HEAD `commit`, or null off-git; `timestamp`; `aggregation`).
 *
 * With `KOVO_GATE_BASE_REF` set, the committed baseline may not be raised above the base ref either.
 *
 * Live-shim conserved mass: every `scripts/path-moves.json` split carrying `liveShimUntil` whose `from` and targets all
 * sit under the scan root is pooled into one `<live-shim:<from>>` bucket on BOTH sides of every comparison (local and
 * base-ref), so a verbatim move from flat `src/server/<monolith>.ts` into `kernel/**` nets to zero, while net growth of
 * the pooled group, of any other subdir, or of the total still fails closed.
 * Exit (`blRatchetExitCode` over the `pass | growth | invalid_input` verdict): 0 pass, 1 heuristic growth (or a
 * raised baseline), 2 usage / IO / corrupt or integrity-failing baseline (subdir/total sums recomputed from files).
 * The baseline is written in the compact `scripts/lib/bl-baseline-format.mts` layout.
 */
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, realpathSync } from 'node:fs'
import { dirname, relative, resolve, sep } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import {
  BL_HEURISTIC_BASELINE_REL,
  BL_REGEX_AGGREGATION,
  blBaselineCountTable,
  blRatchetExitCode,
  blSubdirOf,
  buildBlHeuristicBaseline,
  compareBlHeuristicBaseline,
  parseBlHeuristicBaseline,
  scanBlHeuristicFiles,
} from './lib/bl-audit-debt.mts'
import type {
  BlFileCountTable,
  BlHeuristicBaseline,
  BlRatchetVerdict,
} from './lib/bl-audit-debt.mts'
import { decodeBlHeuristicBaseline, writeBlHeuristicBaseline } from './lib/bl-baseline-format.mts'
import { liveShimSplits, loadRepoMoveLedger, validateLedgerEntries } from './lib/path-aliases.ts'
import { enforceBaseRatchet, raisedCountTables } from './lib/ratchet-base-compare.ts'
import type { StaticCheckContext } from './lib/static-program-cache.mts'

const USAGE =
  'Usage: node scripts/check-bl-heuristic-ratchet.mts [--root <dir>] [--baseline <path>] [--write-baseline] [--json]'

/**
 * Scan-root-relative file -> `<live-shim:<from>>` bucket for each live-shim split fully under the scan root whose
 * ledger entries validate on disk (pure re-export `from` shim of its targets, targets present). Any other group gets
 * no credit, so its files are judged per subdir (fail closed); `refused` explains why.
 */
function liveShimBuckets(
  cwd: string,
  rootLabel: string,
): { bucketOf: Map<string, string>; refused: string[] } {
  const prefix = `${rootLabel}/`
  const ledger = loadRepoMoveLedger(cwd)
  const bucketOf = new Map<string, string>()
  const refused: string[] = []
  for (const [from, targets] of liveShimSplits(ledger)) {
    const members = [from, ...targets]
    if (!members.every(p => p.startsWith(prefix))) {
      refused.push(`${from}: live-shim split straddles the scan root ${rootLabel}`)
      continue
    }
    const res = validateLedgerEntries(cwd, {
      version: 1,
      moves: ledger.moves.filter(m => m.from === from),
    })
    if (!res.ok) {
      refused.push(...res.errors)
      continue
    }
    const bucket = `<live-shim:${from.slice(prefix.length).replaceAll('/', ':')}>`
    for (const m of members) bucketOf.set(m.slice(prefix.length), bucket)
  }
  return { bucketOf, refused }
}

/** Move every pooled file's counts out of its own subdir into its live-shim bucket (total unchanged). */
function poolLiveShims(
  b: BlHeuristicBaseline,
  bucketOf: ReadonlyMap<string, string>,
): BlHeuristicBaseline {
  if (bucketOf.size === 0) return b
  const subdirs = structuredClone(b.subdirs)
  const files: BlFileCountTable = { regexHits: {}, wordlistSets: {} }
  for (const metric of ['regexHits', 'wordlistSets'] as const) {
    for (const [file, n] of Object.entries(b.files[metric])) {
      const bucket = bucketOf.get(file)
      if (bucket === undefined) {
        files[metric][file] = n
        continue
      }
      // A hand-edited baseline missing the subdir goes negative here, i.e. stricter (fail closed).
      for (const [key, delta] of [
        [blSubdirOf(file), -n],
        [bucket, n],
      ] as const) {
        const prev = subdirs[key] ?? { regexHits: 0, wordlistSets: 0 }
        subdirs[key] = { ...prev, [metric]: prev[metric] + delta }
      }
      files[metric][`${bucket}/${file}`] = n
    }
  }
  return { ...b, subdirs, files }
}

/** Which tree and which aggregation produced the scan (`commit` is null off-git, never guessed). */
function scanProvenance(root: string) {
  const r = spawnSync('git', ['-C', root, 'rev-parse', 'HEAD'], {
    ...{ encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] },
  })
  const head = r.status === 0 ? r.stdout.trim() : ''
  return {
    commit: /^[0-9a-f]{40,64}$/.test(head) ? head : null,
    timestamp: new Date().toISOString(),
    aggregation: BL_REGEX_AGGREGATION,
  }
}

/**
 * Exit code for `args` (no `process.exit`). In-process runners pass their per-tree `ctx`: its checkout replaces
 * `process.cwd()` as the directory `--root` / `--baseline` resolve against; the CLI runs without one.
 */
export function main(args: readonly string[], ctx?: StaticCheckContext): number {
  const cwd = ctx ? resolve(ctx.tree.root) : process.cwd()
  const { values } = parseArgs({
    args: [...args],
    options: {
      root: { type: 'string', default: 'src/server' },
      baseline: { type: 'string', default: BL_HEURISTIC_BASELINE_REL },
      'write-baseline': { type: 'boolean', default: false },
      json: { type: 'boolean', default: false },
      help: { type: 'boolean', short: 'h' },
    },
  })
  if (values.help) {
    process.stdout.write(`${USAGE}\n`)
    return 0
  }
  const root = resolve(cwd, values.root)
  if (!existsSync(root))
    throw Object.assign(new Error(`scan root ${root} does not exist`), { exitCode: 2 })
  const baselinePath = resolve(cwd, values.baseline)
  const rootLabel = relative(cwd, root).split(sep).join('/') || '.'
  const current = buildBlHeuristicBaseline(rootLabel, scanBlHeuristicFiles(root))
  const decoded = existsSync(baselinePath)
    ? decodeBlHeuristicBaseline(readFileSync(baselinePath, 'utf8'), baselinePath)
    : null
  if (decoded?.kind === 'invalid_input')
    return report({ kind: 'invalid_input', reason: decoded.reason }, values.json)
  const committed = decoded?.baseline ?? null
  const { bucketOf: buckets, refused } = liveShimBuckets(cwd, rootLabel)
  if (refused.length > 0)
    process.stderr.write(
      `NOTE live-shim pooling refused (judged per subdir):\n  ${refused.join('\n  ')}\n`,
    )
  const compare = (b: BlHeuristicBaseline, c: BlHeuristicBaseline) =>
    compareBlHeuristicBaseline(poolLiveShims(b, buckets), poolLiveShims(c, buckets))

  if (values['write-baseline']) {
    // The written baseline stays the raw per-subdir scan; pooling only applies when comparing.
    const verdict = committed ? compare(committed, current) : null
    if (verdict?.kind === 'growth') {
      process.stderr.write(
        `${verdict.growth.join('\n')}\nFAIL --write-baseline only initializes or tightens ` +
          `${values.baseline}; delete the new heuristics instead of raising the allowance\n`,
      )
      return 1
    }
    mkdirSync(dirname(baselinePath), { recursive: true })
    writeBlHeuristicBaseline(baselinePath, current)
    const t = current.total
    process.stdout.write(
      `wrote ${values.baseline}: regexHits ${t.regexHits}, wordlistSets ${t.wordlistSets}` +
        `${committed ? ` (was ${committed.total.regexHits} / ${committed.total.wordlistSets})` : ''}\n`,
    )
    return 0
  }

  if (!committed)
    throw Object.assign(
      new Error(`${values.baseline} missing (initialize with --write-baseline)`),
      { exitCode: 2 },
    )
  const verdict = compare(committed, current)
  const base = enforceBaseRatchet({
    root: cwd,
    baselineRel: relative(cwd, baselinePath).split(sep).join('/'),
    candidate: committed,
    parse: parseBlHeuristicBaseline,
    compare: (b, c) =>
      raisedCountTables(
        blBaselineCountTable(poolLiveShims(b, buckets)),
        blBaselineCountTable(poolLiveShims(c, buckets)),
      ),
  })
  // The base-ref ratchet (raised allowance / unreadable base) fails first, apart from the scan verdict.
  if (base.messages.length > 0) process.stderr.write(`${base.messages.join('\n')}\n`)
  if (base.exitCode !== 0) return base.exitCode
  if (values.json) {
    process.stdout.write(
      `${JSON.stringify({
        kind: verdict.kind,
        ok: verdict.kind === 'pass',
        growth: verdict.kind === 'growth' ? verdict.growth : [],
        shrunk: verdict.shrunk,
        baseline: committed.total,
        current: current.total,
        provenance: scanProvenance(root),
      })}\n`,
    )
    return blRatchetExitCode(verdict)
  }
  if (verdict.kind === 'pass') {
    const b = committed.total
    const c = current.total
    process.stdout.write(
      `PASS bl-heuristic ratchet: regexHits ${c.regexHits}/${b.regexHits}, wordlistSets ${c.wordlistSets}/${b.wordlistSets}\n`,
    )
    if (verdict.shrunk.length > 0)
      process.stdout.write(
        `NOTE shrunk below baseline (tighten with --write-baseline): ${verdict.shrunk.join('; ')}\n`,
      )
    if (compareBlHeuristicBaseline(committed, current).kind === 'growth')
      process.stdout.write(
        'NOTE passes only via live-shim pooling: run --write-baseline while the shim is still live ' +
          '(the shim-retirement milestone drops the pooling)\n',
      )
    return blRatchetExitCode(verdict)
  }
  return report(verdict, false)
}

function assertNever(x: never): never {
  throw new Error(`unhandled BlRatchetVerdict ${JSON.stringify(x)}`)
}

/** Failure reporting for the non-pass verdicts; the exit code always comes from `blRatchetExitCode`. */
function report(verdict: Exclude<BlRatchetVerdict, { kind: 'pass' }>, json: boolean): 0 | 1 | 2 {
  switch (verdict.kind) {
    case 'growth':
      process.stderr.write(
        `${verdict.growth.join('\n')}\nFAIL bl-heuristic ratchet: new heuristic regexes / wordlists in src/server ` +
          '(replace them with a universal primitive, or tag a true wire-syntax regex `// @syntactic-regex: <reason>`)\n',
      )
      break
    case 'invalid_input':
      if (json)
        process.stdout.write(
          `${JSON.stringify({ kind: verdict.kind, ok: false, reason: verdict.reason })}\n`,
        )
      process.stderr.write(`check-bl-heuristic-ratchet: ${verdict.reason}\n`)
      break
    default:
      return assertNever(verdict)
  }
  return blRatchetExitCode(verdict)
}

const invokedAs = process.argv[1]
if (
  invokedAs &&
  existsSync(invokedAs) &&
  realpathSync(invokedAs) === fileURLToPath(import.meta.url)
) {
  try {
    process.exitCode = main(process.argv.slice(2))
  } catch (err) {
    const code = (err as { exitCode?: number }).exitCode
    process.stderr.write(`check-bl-heuristic-ratchet: ${(err as Error).message}\n${USAGE}\n`)
    process.exitCode = typeof code === 'number' ? code : 2
  }
}
