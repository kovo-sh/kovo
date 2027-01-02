#!/usr/bin/env node
/**
 * Replay Phase 2 of a recorded run on a clone of its store, and print the scorecard (`lib/phase2-replay.mts`, which
 * `eval-tier2-judged-replay.mts --run-dir <dir> --diff` shares).
 *
 * @merge-gate-offline-argv --dry-run
 */
import { basename } from 'node:path'
import { parseArgs } from 'node:util'
import { DEFAULT_PROVIDER } from '../src/domain/provider.ts'
import {
  type Phase2ReplayOptions,
  type Phase2Scorecard,
  recordedDbOf,
  ReplayInputError,
  runPhase2Replay,
} from './lib/phase2-replay.mts'

const USAGE = `Usage: node scripts/replay-phase2-on-run.mts (--run-dir <dir> | --db <kovo.sqlite>) [options]

Replays Phase 2 (intake, thin wire, Defense-Attorney, Tier 2/3 mint) of a recorded run on a clone of its store.

  --run-dir <dir>      directory holding kovo.sqlite (or data/kovo.sqlite)
  --db <file>          the recorded kovo.sqlite
  --repo <dir>         the scanned repository (default: the run's repo under the store's repos/)
  --run-id <uuid>      the run to replay (default: the latest run in the store)
  --model <id|model>   attorney model profile: a profile id, name or model of the recorded store that serves
                       ${DEFAULT_PROVIDER.model} (default: KOVO_TIER2_ATTORNEY_PROFILE, else any that does)
  --dry-run            intake breakdown only: no model, no network, $0
  --json               print the scorecard as one JSON line
  --keep-tmp           keep the cloned store (its path is printed to stderr)
  --help               print this help

Model keys are read from KOVO_CREDENTIALS_DIR, else from credentials/ beside the recorded store.
Exit: 0 replayed, 1 the pass failed or reached no verdict, 2 usage or input error.`

type CliCommand =
  | { readonly kind: 'help' }
  | {
      readonly kind: 'replay'
      readonly json: boolean
      readonly options: Omit<Phase2ReplayOptions, 'signal'>
    }

function dbOf(runDir: string | undefined, db: string | undefined): string {
  if ((runDir === undefined) === (db === undefined))
    throw new ReplayInputError('pass exactly one of --run-dir <dir> and --db <kovo.sqlite>')
  return db ?? recordedDbOf(runDir!)
}

function parseCli(argv: readonly string[]): CliCommand {
  const text = { type: 'string' } as const
  const flag = { type: 'boolean', default: false } as const
  let values
  try {
    ;({ values } = parseArgs({
      args: [...argv],
      options: {
        'run-dir': text,
        db: text,
        repo: text,
        'run-id': text,
        model: text,
        'dry-run': flag,
        json: flag,
        'keep-tmp': flag,
        help: flag,
      },
    }))
  } catch (err) {
    throw new ReplayInputError(err instanceof Error ? err.message : String(err))
  }
  if (values.help) return { kind: 'help' }
  const model = values.model ?? null
  if (values['dry-run'] && model !== null)
    throw new ReplayInputError('--dry-run calls no model: drop --model')
  return {
    kind: 'replay',
    json: values.json,
    options: {
      db: dbOf(values['run-dir'], values.db),
      repo: values.repo ?? null,
      runId: values['run-id'] ?? null,
      mode: values['dry-run'] ? { kind: 'dry_run' } : { kind: 'live', model },
      keepTmp: values['keep-tmp'],
    },
  }
}

const breakdownOf = (counts: Readonly<Record<string, number>>): string =>
  Object.entries(counts)
    .map(([reason, n]) => `${reason}=${n}`)
    .join(' ') || 'none'

function renderScorecard(s: Phase2Scorecard): string {
  return [
    `run ${s.runId} (${s.mode})`,
    `intake   leads=${s.leads} boardLeads=${s.boardLeads} sealedEffects=${s.sealedEffects} sourceOnly=${s.sourceOnly}`,
    `refused  ${breakdownOf(s.refusedByReason)}`,
    ...(s.mode === 'live'
      ? [
          `verdicts tier2=${s.tier2Confirmed} tier3=${s.tier3Confirmed} argued=${s.argued}`,
          `outcomes ${breakdownOf(s.outcomes)}`,
        ]
      : []),
    `cost     $${s.spendUsd.toFixed(4)} in ${(s.wallMs / 1000).toFixed(1)}s`,
  ].join('\n')
}

async function main(argv: readonly string[]): Promise<number> {
  const interrupt = new AbortController()
  for (const name of ['SIGINT', 'SIGTERM'] as const)
    process.once(name, () => interrupt.abort(new Error(`interrupted by ${name}`)))
  try {
    const command = parseCli(argv)
    if (command.kind === 'help') {
      process.stdout.write(`${USAGE}\n`)
      return 0
    }
    const scorecard = await runPhase2Replay({ ...command.options, signal: interrupt.signal })
    process.stdout.write(
      `${command.json ? JSON.stringify(scorecard) : renderScorecard(scorecard)}\n`,
    )
    if (scorecard.failure === null) return 0
    process.stderr.write(`replay-phase2: ${scorecard.failure}\n`)
    return 1
  } catch (err) {
    process.stderr.write(`replay-phase2: ${err instanceof Error ? err.message : String(err)}\n`)
    if (!(err instanceof ReplayInputError)) return 1
    process.stderr.write(`Run ${basename(import.meta.filename)} --help for usage.\n`)
    return 2
  }
}

if (import.meta.main) process.exit(await main(process.argv.slice(2)))
