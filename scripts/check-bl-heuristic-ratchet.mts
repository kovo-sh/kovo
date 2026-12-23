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
 * (scan-root HEAD `commit`, or null off-git; `timestamp`; `aggregation`), the counted `vocabulary` sources per
 * variant, and `exemptions[]` (+ `exemptionSummary`): every valid / rejected `@syntactic-regex` tag and every
 * AST-verified closed enum the scan exempted.
 *
 * Debt caps (`scripts/lib/bl-debt-totals.mts`): the baseline's `debt` totals (rejected `@syntactic-regex` tags and the
 * counted V2..V5 / lookup_record vocabulary sources) are shrink-only too. A baseline without the section (written
 * before it existed) is the one-time bootstrap: no debt verdict until `--write-baseline` records it.
 *
 * With `KOVO_GATE_BASE_REF` set, the committed baseline may not be raised above the base ref either (a base ref
 * without `debt` bootstraps; dropping a tracked `debt` section is a raise).
 *
 * Live-shim conserved mass: every `scripts/path-moves.json` split carrying `liveShimUntil` whose `from` and targets all
 * sit under the scan root is pooled into one `<live-shim:<from>>` bucket on BOTH sides of every comparison (local and
 * base-ref), so a verbatim move from flat `src/server/<monolith>.ts` into `kernel/**` nets to zero, while net growth of
 * the pooled group, of any other subdir, or of the total still fails closed. A split whose members share one subdir is
 * not pooled (it already nets to zero there); stale per-file slack of a cross-subdir split stays with the member subdir
 * that needs it (`poolLiveShimPair`), never raising the allowance.
 * Exit (`blRatchetExitCode` over the `pass | growth | invalid_input` verdict): 0 pass, 1 heuristic growth (or a
 * raised baseline), 2 usage / IO / corrupt or integrity-failing baseline (subdir/total sums recomputed from files).
 * A `baseline.files` entry naming a file absent from the scan (and not live-shim pooled) fails closed as stale slack
 * (`stale allowance for missing file <f>: run --write-baseline`), even while its subdir sum still passes.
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
  BlExemption,
  BlFileCountTable,
  BlFileScan,
  BlHeuristicBaseline,
  BlRatchetVerdict,
} from './lib/bl-audit-debt.mts'
import { emptyVocabularyCounts, VOCABULARY_VARIANTS } from './lib/bl-vocabulary-source.mts'
import { decodeBlHeuristicBaseline, writeBlHeuristicBaseline } from './lib/bl-baseline-format.mts'
import { blDebtRaised, rejectedTagLocations } from './lib/bl-debt-totals.mts'
import type { BlDebtAllowance } from './lib/bl-debt-totals.mts'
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
    // A split inside one subdir already nets to zero there; pooling it would only expose stale per-file slack.
    if (new Set(members.map(m => blSubdirOf(m.slice(prefix.length)))).size === 1) continue
    const bucket = `<live-shim:${from.slice(prefix.length).replaceAll('/', ':')}>`
    for (const m of members) bucketOf.set(m.slice(prefix.length), bucket)
  }
  return { bucketOf, refused }
}

/**
 * Pool one compared pair (`b` = allowance side, `c` = judged side): every pooled file's counts move out of its own
 * subdir into its live-shim bucket on both sides (each side's total unchanged). A member subdir whose split files carry
 * more allowance than they now hold (stale per-file slack, `t_d > u_d`) keeps back the part of that unused slack its
 * remaining files need, capped per subdir at `t_d - u_d` and in sum at the group's own unused slack. So:
 *   - the allowance total is conserved (never raised), so total growth always fails;
 *   - the bucket keeps `>=` the group's current count only while the group did not grow (group growth fails);
 *   - a member subdir's pooled allowance stays `<= B_d - u_d`, so it passes pooled only if it passes unpooled too.
 * Slack is handed out in sorted subdir order (deterministic); a split it cannot cover stays a failure (fail closed).
 */
function poolLiveShimPair(
  b: BlHeuristicBaseline,
  c: BlHeuristicBaseline,
  bucketOf: ReadonlyMap<string, string>,
): [BlHeuristicBaseline, BlHeuristicBaseline] {
  if (bucketOf.size === 0) return [b, c]
  const sides = [b, c].map(x => ({
    subdirs: structuredClone(x.subdirs),
    files: { regexHits: {}, wordlistSets: {} } as BlFileCountTable,
  }))
  const zero = { regexHits: 0, wordlistSets: 0 }
  for (const metric of ['regexHits', 'wordlistSets'] as const) {
    // bucket -> member subdir -> [allowance moved out (t_d), current moved out (u_d)]
    const moved = new Map<string, Map<string, [number, number]>>()
    ;[b, c].forEach((x, side) => {
      const out = sides[side]!
      for (const [file, n] of Object.entries(x.files[metric])) {
        const bucket = bucketOf.get(file)
        if (bucket === undefined) {
          out.files[metric][file] = n
          continue
        }
        // A hand-edited baseline missing the subdir goes negative here, i.e. stricter (fail closed).
        for (const [key, delta] of [
          [blSubdirOf(file), -n],
          [bucket, n],
        ] as const) {
          const prev = out.subdirs[key] ?? zero
          out.subdirs[key] = { ...prev, [metric]: prev[metric] + delta }
        }
        out.files[metric][`${bucket}/${file}`] = n
        const perSub = moved.get(bucket) ?? new Map<string, [number, number]>()
        const tu = perSub.get(blSubdirOf(file)) ?? [0, 0]
        tu[side] += n
        perSub.set(blSubdirOf(file), tu)
        moved.set(bucket, perSub)
      }
    })
    const [allow, now] = sides as [(typeof sides)[0], (typeof sides)[0]]
    for (const [bucket, perSub] of [...moved].sort(([x], [y]) => x.localeCompare(y))) {
      let slack = [...perSub.values()].reduce((n, [t, u]) => n + t - u, 0)
      for (const [sub, [t, u]] of [...perSub].sort(([x], [y]) => x.localeCompare(y))) {
        if (slack <= 0) break
        const need = (now.subdirs[sub]?.[metric] ?? 0) - (allow.subdirs[sub]?.[metric] ?? 0)
        const r = Math.min(t - u, need, slack)
        if (r <= 0) continue
        for (const [key, delta] of [
          [sub, r],
          [bucket, -r],
        ] as const) {
          const prev = allow.subdirs[key] ?? zero
          allow.subdirs[key] = { ...prev, [metric]: prev[metric] + delta }
        }
        slack -= r
      }
    }
  }
  return [
    { ...b, ...sides[0]! },
    { ...c, ...sides[1]! },
  ]
}

/**
 * `--json` telemetry: counted vocabulary sources per variant (`bl-vocabulary-source.mts`; only `V1_frozen_list` is
 * ratcheted, as `wordlistSets`) and every exemption the scan granted (`exemptions[]`, scan-root-relative files), with a
 * per-kind summary so a `rejected_syntactic_tag` backlog is visible without paging the list.
 */
function exemptionTelemetry(scanned: readonly BlFileScan[]) {
  const vocabulary = emptyVocabularyCounts()
  const exemptionSummary: Record<BlExemption['kind'], number> = {
    syntactic_tag: 0,
    rejected_syntactic_tag: 0,
    closed_enum: 0,
  }
  for (const f of scanned) {
    for (const v of VOCABULARY_VARIANTS) vocabulary[v] += f.vocabulary[v]
    for (const e of f.exemptions) exemptionSummary[e.kind] += 1
  }
  return { vocabulary, exemptionSummary, exemptions: scanned.flatMap(f => f.exemptions) }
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
  const scanned = scanBlHeuristicFiles(root)
  const current = buildBlHeuristicBaseline(rootLabel, scanned)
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
    withRejectedTagLocations(
      compareBlHeuristicBaseline(...poolLiveShimPair(b, c, buckets)),
      rejectedTagLocations(scanned, rootLabel),
    )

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
        `${committed ? ` (was ${committed.total.regexHits} / ${committed.total.wordlistSets})` : ''}` +
        `; ${debtSummary(current.debt)}${committed?.debt.kind === 'untracked' ? ' (debt caps bootstrapped)' : ''}\n`,
    )
    return 0
  }

  if (!committed)
    throw Object.assign(
      new Error(`${values.baseline} missing (initialize with --write-baseline)`),
      { exitCode: 2 },
    )
  const verdict = withStaleAllowances(
    compare(committed, current),
    staleAllowances(committed, new Set(scanned.map(f => f.file)), buckets),
  )
  const base = enforceBaseRatchet({
    root: cwd,
    baselineRel: relative(cwd, baselinePath).split(sep).join('/'),
    candidate: committed,
    parse: parseBlHeuristicBaseline,
    compare: (b, c) => {
      const [pb, pc] = poolLiveShimPair(b, c, buckets)
      return [
        ...raisedCountTables(blBaselineCountTable(pb), blBaselineCountTable(pc)),
        ...blDebtRaised(pb.debt, pc.debt),
      ]
    },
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
        debt: { baseline: committed.debt, current: current.debt },
        ...exemptionTelemetry(scanned),
        provenance: scanProvenance(root),
      })}\n`,
    )
    return blRatchetExitCode(verdict)
  }
  if (verdict.kind === 'pass') {
    const b = committed.total
    const c = current.total
    process.stdout.write(
      `PASS bl-heuristic ratchet: regexHits ${c.regexHits}/${b.regexHits}, wordlistSets ${c.wordlistSets}/${b.wordlistSets}` +
        `; ${debtSummary(current.debt)}\n`,
    )
    if (committed.debt.kind === 'untracked')
      process.stdout.write(
        `NOTE ${values.baseline} has no debt section yet: run --write-baseline to start the debt caps\n`,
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

/**
 * Baseline per-file allowances naming a file the scan no longer sees (deleted or moved) and not pooled into a live-shim
 * bucket: phantom slack that would let a sibling in the same subdir grow unnoticed, so it fails closed.
 */
function staleAllowances(
  committed: BlHeuristicBaseline,
  scannedFiles: ReadonlySet<string>,
  bucketOf: ReadonlyMap<string, string>,
): string[] {
  const named = new Set([
    ...Object.keys(committed.files.regexHits),
    ...Object.keys(committed.files.wordlistSets),
  ])
  return [...named]
    .filter(f => !scannedFiles.has(f) && !bucketOf.has(f))
    .sort()
    .map(f => `stale allowance for missing file ${committed.root}/${f}: run --write-baseline`)
}

function withStaleAllowances(
  verdict: ReturnType<typeof compareBlHeuristicBaseline>,
  stale: readonly string[],
): ReturnType<typeof compareBlHeuristicBaseline> {
  const [first, ...rest] = [...stale, ...(verdict.kind === 'growth' ? verdict.growth : [])]
  return first === undefined
    ? verdict
    : { kind: 'growth', growth: [first, ...rest], shrunk: verdict.shrunk }
}

/** On a grown `debt rejectedSyntacticTags` cap, every rejected tag of the scan follows that line. */
function withRejectedTagLocations(
  verdict: ReturnType<typeof compareBlHeuristicBaseline>,
  locations: readonly string[],
): ReturnType<typeof compareBlHeuristicBaseline> {
  if (verdict.kind !== 'growth') return verdict
  const after = (line: string) => (line.includes(' debt rejectedSyntacticTags: ') ? locations : [])
  const [first, ...rest] = verdict.growth
  return {
    kind: 'growth',
    growth: [first, ...after(first), ...rest.flatMap(line => [line, ...after(line)])],
    shrunk: verdict.shrunk,
  }
}

function debtSummary(debt: BlDebtAllowance): string {
  switch (debt.kind) {
    case 'untracked':
      return 'debt untracked'
    case 'tracked':
      return `debt ${Object.entries(debt.totals)
        .map(([k, n]) => `${k} ${n}`)
        .join(', ')}`
    default:
      return assertNever(debt)
  }
}

function assertNever(x: never): never {
  throw new Error(`unhandled ratchet variant ${JSON.stringify(x)}`)
}

/** Failure reporting for the non-pass verdicts; the exit code always comes from `blRatchetExitCode`. */
function report(verdict: Exclude<BlRatchetVerdict, { kind: 'pass' }>, json: boolean): 0 | 1 | 2 {
  switch (verdict.kind) {
    case 'growth':
      process.stderr.write(
        `${verdict.growth.join('\n')}\nFAIL bl-heuristic ratchet: new heuristic regexes / wordlists / debt in src/server ` +
          '(replace them with a universal primitive, or tag a true wire-syntax regex ' +
          '`// @syntactic-regex: <rfc|wire-grammar|canary|redaction|lexer> <citation> [— reason]`, ' +
          'grammar in scripts/lib/syntactic-tag.mts; a rejected tag still counts as debt)\n',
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
