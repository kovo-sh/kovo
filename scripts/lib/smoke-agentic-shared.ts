// Shared constants, CLI argument types and failure helper for the smoke battery (`scripts/smoke-agentic.ts`).

import { spawnSync } from 'node:child_process'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const HERE = dirname(fileURLToPath(import.meta.url))
export const ROOT = resolve(HERE, '../..')
export const CORPUS_PATH = join(ROOT, 'tests/fixtures/fp-traps/fp-archetypes.json')
export const DEFAULT_DATA_DIR = process.env.KOVO_DATA_DIR || join(homedir(), 'guardian-data')
export const DEFAULT_OUT = join(ROOT, '.kovo/smoke-battery')
export const HARDENED_NODE_FLAGS = [
  '--disable-proto=delete',
  '--enable-experimental-regexp-engine-on-excessive-backtracks',
  '--regexp-backtracks-before-fallback=10000',
] as const

export const SMOKE_VERSION = 1
export const LIFT_APPS = ['acme-saas'] as const
export const ROTATION_APPS = ['shopflow', 'opsportal'] as const
export type Tier = 0 | 1 | 2
/** Tier 0 archetypes replayed through a direct impact assessor (`smoke-agentic-corpus.ts` `evaluateArchetype`). */
export const ASSESSOR_KINDS = [
  'business_logic',
  'mass_assignment',
  'csrf',
  'authorization',
  'bfla',
] as const
export type AssessorKind = (typeof ASSESSOR_KINDS)[number]

export interface SmokeArgs {
  /** Repository/worktree root used for child processes (calibration varies this). */
  repoRoot: string
  tier: Tier
  dryRun: boolean
  cellIndex: number
  seed: number
  durationSec: number
  trapDurationSec: number
  outDir: string
  dataDir: string
  snapshotRoot: string
  floorScorecard?: string
  /** Explicit prior agentic net-new baseline; null unless --lift-baseline is passed. */
  liftBaseline: number | null
  corpusPath: string
  json: boolean
  calibrate: boolean
  variantsPath?: string
  rerunOnMinusOne: boolean
  skipWorkerGate: boolean
  budgetUsdPerCell: number
  help: boolean
}

export function fail(message: string): never {
  throw new Error(message)
}

export function gitSha(): string {
  const result = spawnSync('git', ['rev-parse', '--short=12', 'HEAD'], {
    cwd: ROOT,
    encoding: 'utf8',
  })
  return result.status === 0 ? result.stdout.trim() : 'unknown'
}
