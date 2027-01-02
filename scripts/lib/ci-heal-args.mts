/**
 * ci-auto-heal command line and state paths: the flag parser, the usage text, the exit codes and `resolvePaths`.
 * Pure at import time; scripts/ci-auto-heal.mjs `main` calls it.
 */
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { CI_HEAL_LOG_FILE } from './ci-red-status.mts'
import { resolveKovoStatePath } from './kovo-state-dir.mts'
import { INFRA_FAULT_EXIT } from './merge-infra-verdict.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..')
// FAULT: a GitHub read (gh run list / run view) gave no answer: no verdict on main, nothing recorded, the next tick retries.
export const EXIT = Object.freeze({
  OK: 0,
  RED: 1,
  ESCALATE: 2,
  BLOCKED: 3,
  FAULT: INFRA_FAULT_EXIT,
  USAGE: 64,
})

export const USAGE = `Usage: node scripts/ci-auto-heal.mjs [--check | --heal] [options]

  --check               Inspect only (default): classify the latest non-cancelled run, record state.
  --heal                Also run the healing ladder (rerun transient once / Opus fix / escalate).
  --repo <owner/name>   GitHub repo (default: kovo-sh/kovo)
  --branch <name>       Branch to watch (default: main)
  --max-attempts <n>    Consecutive Opus heal attempts before COORDINATOR_ESCALATE (default: 2)
  --root <dir>          Repository root (default: this checkout)
  --dry-run             Plan only: no dispatch, rerun, merge, push, lock, or state writes.
  --json                Emit one structured JSON object on stdout.
  -h, --help            Show this help.

Exit: 0 green/no-op/healed/rerun/deferred; 1 red (--check) or error; 2 COORDINATOR_ESCALATE;
      3 HEAL_BLOCKED_OPERATOR_LOCK (an operator freeze a heal never waives);
      75 FAULT (a gh read gave no answer: nothing recorded, the next tick retries); 64 usage.
Env: KOVO_CI_HEAL_STATE_DIR, KOVO_STATE_DIR (state dirs: scripts/lib/kovo-state-dir.mts), KOVO_CI_HEAL_PROMPT_DIR, KOVO_GH_BIN.
`

export class UsageError extends Error {}

export interface HealOptions {
  mode: 'check' | 'heal'
  repo: string
  branch: string
  maxAttempts: number
  root: string
  dryRun: boolean
  json: boolean
  help: boolean
}

export function parseArgs(argv: readonly string[]): HealOptions {
  const o: HealOptions = {
    mode: 'check',
    repo: 'kovo-sh/kovo',
    branch: 'main',
    maxAttempts: 2,
    root: REPO_ROOT,
    dryRun: false,
    json: false,
    help: false,
  }
  for (let i = 0; i < argv.length; i += 1) {
    let flag = argv[i]
    let inline: string | undefined
    if (flag.startsWith('--') && flag.includes('='))
      [flag, inline] = [flag.slice(0, flag.indexOf('=')), flag.slice(flag.indexOf('=') + 1)]
    const val = () => {
      const v = inline ?? argv[++i]
      if (v === undefined || v === '') throw new UsageError(`${flag} requires a value`)
      return v
    }
    switch (flag) {
      case '-h':
      case '--help':
        o.help = true
        break
      case '--check':
        o.mode = 'check'
        break
      case '--heal':
        o.mode = 'heal'
        break
      case '--dry-run':
        o.dryRun = true
        break
      case '--json':
        o.json = true
        break
      case '--repo':
        o.repo = val()
        break
      case '--branch':
        o.branch = val()
        break
      case '--root':
        o.root = resolve(val())
        break
      case '--max-attempts': {
        const n = Number(val())
        if (!Number.isInteger(n) || n < 1 || n > 5)
          throw new UsageError('--max-attempts must be an integer in [1, 5]')
        o.maxAttempts = n
        break
      }
      default:
        throw new UsageError(`unknown argument '${argv[i]}'`)
    }
  }
  if (!/^[\w.-]+\/[\w.-]+$/.test(o.repo)) throw new UsageError(`invalid --repo '${o.repo}'`)
  if (!/^[\w./-]+$/.test(o.branch) || o.branch.startsWith('-'))
    throw new UsageError(`invalid --branch '${o.branch}'`)
  return o
}

/** Where one ci-auto-heal process keeps its state, reads the red lock and writes its briefs. */
export interface HealPaths {
  readonly stateDir: string
  readonly stateFile: string
  readonly logFile: string
  readonly pidFile: string
  readonly lockFile: string
  readonly promptDir: string
}

/** The callers' one resolver (kovo-state-dir.mts): `ciHeal` for own files, `gate` for main-red.lock (QA 36471066e). */
export function resolvePaths(env: Record<string, string | undefined> = process.env): HealPaths {
  const stateDir = resolveKovoStatePath('ciHeal', env)
  const lockDir = resolveKovoStatePath('gate', env)
  return {
    stateDir,
    stateFile: join(stateDir, 'ci-heal-state.json'),
    logFile: join(stateDir, CI_HEAL_LOG_FILE),
    pidFile: join(stateDir, 'ci-heal.pid'),
    lockFile: join(lockDir, 'main-red.lock'),
    promptDir: env.KOVO_CI_HEAL_PROMPT_DIR || '/tmp',
  }
}
