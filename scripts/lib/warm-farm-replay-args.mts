/**
 * warm-farm-cassette-replay's command line: usage text, argv parsing, exit codes, target names and display paths.
 */
import { existsSync, statSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import { sanitizeCode } from '../recall-death-map.mjs'

export const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..')
export const EXIT = Object.freeze({ PASS: 0, REGRESSION: 1, USAGE: 2, INFRA: 3 })
export const DEFAULT_CONCURRENCY = 4
/** Finite ceiling (OOM / DoS guard); exceeding it fails loudly, never silently truncates. */
export const MAX_CONCURRENCY = 16 // kovo-cap: physical:WARM_FARM_REPLAY_PARALLELISM

export const USAGE = `usage:
  node scripts/warm-farm-cassette-replay.mjs promote --runs-dir <dir> --pack-dir <dir> [--targets a,b] [--force] [--dry-run]
  node scripts/warm-farm-cassette-replay.mjs replay --pack-dir <dir> --farm-dir <dir> [--foundry-dir <dir>]
       [--kovo-repo <dir>] [--targets a,b] [--concurrency ${DEFAULT_CONCURRENCY}] [--out-dir <dir>]
       [--out <json>] [--no-reset] [--dry-run]`

export class UsageError extends Error {}
export class InfraError extends Error {}

export interface PromoteOpts {
  command: 'promote'
  runsDir: string
  packDir: string
  targets: string[] | null
  force: boolean
  dryRun: boolean
}

export interface ReplayOpts {
  command: 'replay'
  packDir: string
  farmDir: string
  foundryDir: string | null
  kovoRepo: string | null
  outDir: string | null
  out: string | null
  targets: string[] | null
  concurrency: number
  reset: boolean
  dryRun: boolean
}

/** The twin markers a pack manifest entry may carry. */
export interface TwinMarker {
  kind?: string
  variant?: string
  cleanTwin?: boolean
}

export const TARGET_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/
export const TWIN_SUFFIX_RE = /-(?:twin|clean)$/
export const expandHome = (p: string): string =>
  p === '~' || p.startsWith('~/') ? join(homedir(), p.slice(1)) : p
export const absDir = (p: string): string => resolve(expandHome(p))

/** `~`-relative display path: plans and reports never carry the user's home dir verbatim. */
export function redactPath<T>(p: T, home?: string): T | string
export function redactPath(p: unknown, home = homedir()): unknown {
  if (typeof p !== 'string') return p
  return p === home ? '~' : p.startsWith(`${home}/`) ? `~${p.slice(home.length)}` : p
}

/** Clean twins are scanned as `<app>-twin` (warm farm `--twin`) or `<app>-clean`; any confirm is an FP. */
export const isCleanTwin = (target: string): boolean => TWIN_SUFFIX_RE.test(target)
/** Twin polarity for scoring: target suffix, or the pack entry's `kind` / `variant` / `cleanTwin` marker. */
export const isCleanTwinTarget = (target: string, entry?: TwinMarker | null): boolean =>
  isCleanTwin(target) ||
  entry?.kind === 'clean_twin' ||
  entry?.variant === 'clean' ||
  entry?.cleanTwin === true

export const isDir = (p: string): boolean => existsSync(p) && statSync(p).isDirectory()

function parseTargets(raw: string | undefined): string[] | null {
  if (raw === undefined) return null
  const list = [
    ...new Set(
      String(raw)
        .split(',')
        .map(s => s.trim())
        .filter(Boolean),
    ),
  ]
  if (!list.length) throw new UsageError('--targets needs at least one name')
  for (const t of list)
    if (!TARGET_RE.test(t)) throw new UsageError(`invalid target name: ${sanitizeCode(t)}`)
  return list
}

export function parseCli(argv: readonly string[]): PromoteOpts | ReplayOpts {
  const [command, ...rest] = argv
  if (command !== 'promote' && command !== 'replay')
    throw new UsageError('first argument must be promote | replay')
  const { values } = parseArgs({
    args: rest,
    strict: true,
    allowPositionals: false,
    allowNegative: true,
    options: {
      'runs-dir': { type: 'string' },
      'pack-dir': { type: 'string' },
      'farm-dir': { type: 'string' },
      'foundry-dir': { type: 'string' },
      'kovo-repo': { type: 'string' },
      'out-dir': { type: 'string' },
      out: { type: 'string' },
      targets: { type: 'string' },
      concurrency: { type: 'string' },
      reset: { type: 'boolean', default: true },
      force: { type: 'boolean' },
      'dry-run': { type: 'boolean' },
    },
  })
  if (!values['pack-dir']) throw new UsageError('--pack-dir <dir> is required')
  const targets = parseTargets(values.targets)
  const dryRun = values['dry-run'] === true
  if (command === 'promote') {
    if (!values['runs-dir']) throw new UsageError('promote: --runs-dir <dir> is required')
    for (const k of [
      'farm-dir',
      'foundry-dir',
      'kovo-repo',
      'out-dir',
      'out',
      'concurrency',
    ] as const)
      if (values[k] !== undefined) throw new UsageError(`promote does not accept --${k}`)
    return {
      command,
      runsDir: absDir(values['runs-dir']),
      packDir: absDir(values['pack-dir']),
      targets,
      force: values.force === true,
      dryRun,
    }
  }
  if (!values['farm-dir']) throw new UsageError('replay: --farm-dir <dir> is required')
  if (values['runs-dir'] !== undefined || values.force !== undefined)
    throw new UsageError('replay does not accept --runs-dir / --force')
  const concurrency =
    values.concurrency === undefined ? DEFAULT_CONCURRENCY : Number(values.concurrency)
  if (!Number.isInteger(concurrency) || concurrency < 1 || concurrency > MAX_CONCURRENCY)
    throw new UsageError(`--concurrency must be an integer in [1, ${MAX_CONCURRENCY}]`)
  const opt = (raw: string | undefined) => (raw === undefined ? null : absDir(raw))
  return {
    command,
    packDir: absDir(values['pack-dir']),
    farmDir: absDir(values['farm-dir']),
    foundryDir: opt(values['foundry-dir']),
    kovoRepo: opt(values['kovo-repo']),
    outDir: opt(values['out-dir']),
    out: values.out === undefined ? null : resolve(expandHome(values.out)),
    targets,
    concurrency,
    reset: values.reset !== false,
    dryRun,
  }
}
