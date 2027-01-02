#!/usr/bin/env node
/**
 * flash-gauntlet-bisect: test HEAD on the flash gauntlet and bisect a recall drop or a clean-twin FP to its commit
 * (`scripts/lib/flash-gauntlet/bisect.mts`), or stage a frozen regression case (`auto-freeze.mts`).
 *
 *   node scripts/flash-gauntlet-bisect.mts --mode smoke            $0, 127.0.0.1 only
 *   node scripts/flash-gauntlet-bisect.mts --mode live             real scans, at most $20.00 per UTC day
 *   node scripts/flash-gauntlet-bisect.mts --mode live --dry-run   print the plan; nothing runs
 *   node scripts/flash-gauntlet-bisect.mts --budget                print today's spend ledger
 *   node scripts/flash-gauntlet-bisect.mts --auto-freeze-from <summary.json> --out-dir <dir>
 *
 * @merge-gate-offline-argv --mode smoke
 * `--mode live` is refused under `node --test`, and `live-llm-eval-fence.mts` keeps it out of merge gates.
 *
 * Exit: 0 clean / skipped / plan / staged, 1 regression or freeze rejected, 2 usage or runtime error,
 * 3 DAILY_BUDGET_EXHAUSTED, 75 inconclusive (nothing recorded as tested).
 */
import { homedir } from 'node:os'
import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import { type AutoFreezeRequest, autoFreeze } from './lib/flash-gauntlet/auto-freeze.mts'
import {
  type FlashBisectOptions,
  type FlashBisectOutcome,
  formatBisectReport,
  formatSpend,
  planFlashBisect,
  runFlashBisect,
} from './lib/flash-gauntlet/bisect.mts'
import { inspectSpend } from './lib/flash-gauntlet/bisect-spend.mts'
import { assertNever } from './lib/flash-gauntlet/gate.mts'
import { INFRA_FAULT_EXIT } from './lib/merge-infra-verdict.mts'

const ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const BUDGET_EXHAUSTED_EXIT = 3

const USAGE = `Usage: node scripts/flash-gauntlet-bisect.mts --mode smoke|live [--dry-run] [--json]
  suite:  [--preset fast|nasty (default nasty) | --cases <csv> | --pick <n>] [--seed <n>=1] [--timeout-sec <n>=60]
  live:   [--budget-usd <n>=0.05 per scan] [--concurrency <n>=4] [--data-dir <operator data dir>]
  range:  [--good <ref>] (default: the last clean HEAD; an explicit --good re-tests HEAD)
          [--repo-root <dir>] (checkout to bisect, default this one)
       node scripts/flash-gauntlet-bisect.mts --budget [--json]
       node scripts/flash-gauntlet-bisect.mts --auto-freeze-from <summary.json> --out-dir <dir outside any checkout>
          [--case-id <slug>] [--private-targets <file>] [--json]`

type Command =
  | { readonly kind: 'help' }
  | { readonly kind: 'budget' }
  | { readonly kind: 'freeze'; readonly req: AutoFreezeRequest }
  | {
      readonly kind: 'bisect'
      readonly dryRun: boolean
      readonly opts: Omit<FlashBisectOptions, 'signal'>
    }

function positive(flag: string, raw: string, integer: boolean): number {
  const n = Number(raw)
  if (!Number.isFinite(n) || n <= 0 || (integer && !Number.isSafeInteger(n)))
    throw new Error(`--${flag} needs a positive ${integer ? 'integer' : 'number'} (got ${raw})`)
  return n
}

function parseCommand(argv: readonly string[]): { readonly cmd: Command; readonly json: boolean } {
  // One spelling only: the merge-gate fence reads `--mode <value>` tokens.
  const joined = argv.find(a => /^--[a-z-]+=/.test(a))
  if (joined !== undefined) throw new Error(`write "--flag value", not ${joined}`)
  const { values: v } = parseArgs({
    args: [...argv],
    options: {
      mode: { type: 'string' },
      preset: { type: 'string' },
      cases: { type: 'string' },
      pick: { type: 'string' },
      seed: { type: 'string', default: '1' },
      'timeout-sec': { type: 'string', default: '60' },
      'budget-usd': { type: 'string', default: '0.05' },
      concurrency: { type: 'string', default: '4' },
      'data-dir': { type: 'string' },
      good: { type: 'string' },
      'repo-root': { type: 'string', default: ROOT },
      'dry-run': { type: 'boolean', default: false },
      budget: { type: 'boolean', default: false },
      'auto-freeze-from': { type: 'string' },
      'out-dir': { type: 'string' },
      'case-id': { type: 'string' },
      'private-targets': { type: 'string' },
      json: { type: 'boolean', default: false },
      help: { type: 'boolean', short: 'h', default: false },
    },
  })
  const { json } = v
  if (v.help) return { cmd: { kind: 'help' }, json }
  const from = v['auto-freeze-from']
  if ([v.mode !== undefined, v.budget, from !== undefined].filter(Boolean).length !== 1)
    throw new Error('pass exactly one of --mode, --budget, --auto-freeze-from')
  if (v.budget) return { cmd: { kind: 'budget' }, json }
  if (from !== undefined) {
    const outDir = v['out-dir']
    if (outDir === undefined) throw new Error('--auto-freeze-from needs --out-dir')
    const targets = v['private-targets']
    const req: AutoFreezeRequest = {
      repoRoot: ROOT,
      summaryPath: resolve(from),
      outDir: resolve(outDir),
      caseId: v['case-id'] ?? null,
      privateTargets: targets === undefined ? null : resolve(targets),
    }
    return { cmd: { kind: 'freeze', req }, json }
  }
  if (v.mode !== 'smoke' && v.mode !== 'live')
    throw new Error(`--mode must be smoke or live (got ${v.mode})`)
  if (
    v['out-dir'] !== undefined ||
    v['case-id'] !== undefined ||
    v['private-targets'] !== undefined
  )
    throw new Error('--out-dir, --case-id and --private-targets need --auto-freeze-from')
  const picked = (['preset', 'cases', 'pick'] as const).flatMap(k =>
    v[k] === undefined ? [] : [[`--${k}`, v[k]]],
  )
  if (picked.length > 1) throw new Error('--preset, --cases and --pick are exclusive')
  const seed = Number(v.seed)
  if (!Number.isSafeInteger(seed) || seed < 0)
    throw new Error('--seed needs a non-negative integer')
  const opts: Omit<FlashBisectOptions, 'signal'> = {
    repoRoot: resolve(v['repo-root']),
    home: homedir(),
    mode: v.mode,
    selection: picked[0] ?? ['--preset', 'nasty'],
    seed,
    budgetUsd: positive('budget-usd', v['budget-usd'], false),
    timeoutSec: positive('timeout-sec', v['timeout-sec'], true),
    concurrency: positive('concurrency', v.concurrency, true),
    dataDir: v['data-dir'] === undefined ? null : resolve(v['data-dir']),
    good: v.good ?? null,
    now: () => new Date(),
  }
  return { cmd: { kind: 'bisect', dryRun: v['dry-run'], opts }, json }
}

function exitOf(o: FlashBisectOutcome): number {
  switch (o.kind) {
    case 'skipped':
    case 'clean':
      return 0
    case 'no_baseline':
    case 'not_reproduced':
    case 'culprit':
    case 'narrowed':
      return 1
    case 'budget_exhausted':
      return BUDGET_EXHAUSTED_EXIT
    case 'inconclusive':
      return INFRA_FAULT_EXIT
    default:
      return assertNever(o)
  }
}

async function bisect(opts: Omit<FlashBisectOptions, 'signal'>) {
  // An interrupt stops the running child, then every `finally` (settlement, worktree removal) and the report run.
  const abort = new AbortController()
  const onSignal = (): void => abort.abort()
  process.on('SIGINT', onSignal)
  process.on('SIGTERM', onSignal)
  try {
    return await runFlashBisect({ ...opts, signal: abort.signal })
  } finally {
    process.off('SIGINT', onSignal)
    process.off('SIGTERM', onSignal)
  }
}

async function main(argv: readonly string[]): Promise<number> {
  let parsed: ReturnType<typeof parseCommand>
  try {
    parsed = parseCommand(argv)
  } catch (err) {
    process.stderr.write(`${err instanceof Error ? err.message : String(err)}\n${USAGE}\n`)
    return 2
  }
  const { cmd, json } = parsed
  const print = (value: unknown, text: string): void =>
    void process.stdout.write(json ? `${JSON.stringify(value)}\n` : `${text}\n`)
  switch (cmd.kind) {
    case 'help':
      process.stdout.write(`${USAGE}\n`)
      return 0
    case 'budget': {
      const spend = inspectSpend(homedir(), new Date())
      print(spend, formatSpend(spend))
      return 0
    }
    case 'freeze': {
      const o = await autoFreeze(cmd.req)
      print(
        o,
        o.kind === 'staged'
          ? `STAGED ${o.file}\nto promote: rerun flash-gauntlet.mts --freeze-from ${cmd.req.summaryPath} on a branch`
          : [`REJECTED at ${o.stage} (nothing written)`, ...o.reasons.map(r => `  ${r}`)].join(
              '\n',
            ),
      )
      return o.kind === 'staged' ? 0 : 1
    }
    case 'bisect': {
      if (cmd.dryRun) {
        const plan = planFlashBisect({ ...cmd.opts, signal: new AbortController().signal })
        const next = plan.wouldSkip ? 'skip ($0)' : `test HEAD, then <= ${plan.maxSteps} steps`
        print(
          plan,
          `DRY-RUN ${plan.suite}\nHEAD ${plan.head}, good ${plan.good ?? '-'} (${plan.range} commits): ` +
            `${next}\n${formatSpend(plan.spend)}`,
        )
        return 0
      }
      if (cmd.opts.mode === 'live' && process.env.NODE_TEST_CONTEXT !== undefined) {
        process.stderr.write('--mode live is refused under node --test (real LLM spend)\n')
        return 2
      }
      const { report, files } = await bisect(cmd.opts)
      const where = files === null ? '' : `report ${files.md}`
      print({ ...report, files }, `${formatBisectReport(report)}${where}`)
      return exitOf(report.outcome)
    }
    default:
      return assertNever(cmd)
  }
}

main(process.argv.slice(2)).then(
  code => {
    process.exitCode = code
  },
  (err: unknown) => {
    process.stderr.write(
      `[flash-bisect] fatal: ${err instanceof Error ? err.stack : String(err)}\n`,
    )
    process.exitCode = 2
  },
)
