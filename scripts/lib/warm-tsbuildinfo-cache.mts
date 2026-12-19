/**
 * Per-base-SHA warm `.tsbuildinfo` cache (THROUGHPUT-10X-LAYER2: c), layered on scripts/lib/tsc-seed.mts (the ONE
 * buildinfo publisher/installer: origin sidecars, exact path re-anchoring, TS-version checks).
 *
 * Layout under `$KOVO_TSBUILDINFO_CACHE_DIR` (default `~/.cache/kovo/tsbuildinfo/`, never `/tmp`), one slot per base
 * commit: `<sha>.tsbuildinfo` + `<sha>.tsbuildinfo.origin.json` + `.sha` stamp (tsc-seed's seed format) and a
 * `<sha>.tsbuildinfo.used` last-use stamp (epoch ms) driving LRU eviction.
 *
 *   - seed: install slot `<sha(--base)>` into the worktree's buildinfo (default `.kovo/tsc.tsbuildinfo`) via
 *     tsc-seed `install`, which writes a re-anchored COPY: the shared slot bytes are never mutated, so concurrent
 *     workers' `tsc --incremental --tsBuildInfoFile <copy>` runs start warm from the same slot (copy-on-write). A
 *     missing slot is first snapshotted from the host main seed when that seed's `.sha` stamp is exactly the base.
 *   - publish: store a green buildinfo of a checkout at `--base` as that SHA's slot.
 *   - Every seed/publish stamps the slot's last use and evicts the least recently used slots beyond the retained
 *     count (default WARM_TSBUILDINFO_RETAINED_BASES), sidecars included.
 *
 * CLI (exit 0 = installed/published, 1 = no usable slot / rejected, 2 = usage or git error):
 *   node scripts/lib/warm-tsbuildinfo-cache.mts seed --root <wt> --base <ref> [--local <file>] [--dir <cache>]
 *   node scripts/lib/warm-tsbuildinfo-cache.mts publish --root <wt> --base <ref> --from <buildinfo> [--dir <cache>]
 *   node scripts/lib/warm-tsbuildinfo-cache.mts prune [--dir <cache>] [--keep <n>]
 */
import { spawnSync } from 'node:child_process'
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import { parseArgs } from 'node:util'
import { pathToFileURL } from 'node:url'
import { hostTscSeedFiles, install, ORIGIN_SUFFIX, publish } from './tsc-seed.mts'

type Env = Record<string, string | undefined>

/** Operator-specified LRU retention (THROUGHPUT-10X-LAYER2: c): base SHAs kept on disk. */
export const WARM_TSBUILDINFO_RETAINED_BASES = 5
/** Hard wall clock for the `git rev-parse` resolving `--base`. */
const GIT_REV_PARSE_TIMEOUT_MS = 30_000
const SLOT_EXT = '.tsbuildinfo'
const USED_SUFFIX = '.used'
const SHA_RE = /^[0-9a-f]{40,64}$/

export function warmTsbuildinfoCacheDir(env: Env = process.env): string {
  return env.KOVO_TSBUILDINFO_CACHE_DIR || join(homedir(), '.cache', 'kovo', 'tsbuildinfo')
}

export function warmSlotFile(dir: string, sha: string): string {
  if (!SHA_RE.test(sha))
    throw new Error(`warm-tsbuildinfo-cache: not a full commit id: ${JSON.stringify(sha)}`)
  return join(dir, `${sha}${SLOT_EXT}`)
}

const slotSidecars = (slot: string): string[] => [
  slot,
  `${slot}${ORIGIN_SUFFIX}`,
  `${slot}.sha`,
  `${slot}${USED_SUFFIX}`,
]

function writeAtomic(file: string, text: string): void {
  const tmp = `${file}.${process.pid}.tmp`
  writeFileSync(tmp, text)
  renameSync(tmp, file)
}

function copyAtomic(from: string, to: string): void {
  const tmp = `${to}.${process.pid}.tmp`
  copyFileSync(from, tmp)
  renameSync(tmp, to)
}

function lastUsedMs(slot: string): number {
  try {
    const n = Number(readFileSync(`${slot}${USED_SUFFIX}`, 'utf8').trim())
    return Number.isFinite(n) ? n : 0
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return 0
    throw err
  }
}

/** Evict least recently used slots beyond `keep` (with every sidecar); returns the evicted SHAs. */
export function pruneWarmCache(
  dir: string,
  keep: number = WARM_TSBUILDINFO_RETAINED_BASES,
): string[] {
  if (!Number.isInteger(keep) || keep < 1)
    throw new Error(`warm-tsbuildinfo-cache: keep must be a positive integer (got ${keep})`)
  if (!existsSync(dir)) return []
  const slots = readdirSync(dir)
    .filter(name => name.endsWith(SLOT_EXT) && SHA_RE.test(name.slice(0, -SLOT_EXT.length)))
    .map(name => ({ sha: name.slice(0, -SLOT_EXT.length), slot: join(dir, name) }))
    .map(s => ({ ...s, used: lastUsedMs(s.slot) }))
    .sort((a, b) => b.used - a.used || a.sha.localeCompare(b.sha))
  const evicted = slots.slice(keep)
  for (const { slot } of evicted) for (const f of slotSidecars(slot)) rmSync(f, { force: true })
  return evicted.map(e => e.sha)
}

function touch(slot: string, now: number): void {
  writeAtomic(`${slot}${USED_SUFFIX}`, `${now}\n`)
}

export type WarmSeedOutcome =
  | { installed: true; slot: string; snapshotFromMain: boolean; evicted: string[] }
  | { installed: false; reason: string }

export interface WarmCacheOptions {
  dir?: string
  keep?: number
  now?: number
  env?: Env
}

/** Copy the host main seed into `slot` when its `.sha` stamp names exactly `sha` (seed bytes + origin verbatim). */
function snapshotHostMainSeed(slot: string, sha: string, env: Env): boolean {
  const main = hostTscSeedFiles(env).main
  if (!existsSync(main) || !existsSync(`${main}${ORIGIN_SUFFIX}`) || !existsSync(`${main}.sha`))
    return false
  if (readFileSync(`${main}.sha`, 'utf8').trim() !== sha) return false
  // Sidecar first: a reader seeing the slot always finds the origin that matches its bytes (tsc-seed re-hashes it).
  copyAtomic(`${main}${ORIGIN_SUFFIX}`, `${slot}${ORIGIN_SUFFIX}`)
  copyAtomic(main, slot)
  writeAtomic(`${slot}.sha`, `${sha}\n`)
  return true
}

/** Seed `localFile` of checkout `root` warm from base commit `sha`'s slot (copy-on-write; slot never written). */
export function seedWarmTsbuildinfo(
  root: string,
  localFile: string,
  sha: string,
  opts: WarmCacheOptions = {},
): WarmSeedOutcome {
  const env = opts.env ?? process.env
  const dir = opts.dir ?? warmTsbuildinfoCacheDir(env)
  const slot = warmSlotFile(dir, sha)
  mkdirSync(dir, { recursive: true })
  const snapshotFromMain = !existsSync(slot) && snapshotHostMainSeed(slot, sha, env)
  if (!existsSync(slot)) return { installed: false, reason: `no_slot:${sha}` }
  mkdirSync(resolve(localFile, '..'), { recursive: true })
  const r = install(slot, localFile, root)
  if (!r.installed) return { installed: false, reason: r.reason }
  touch(slot, opts.now ?? Date.now())
  return { installed: true, slot, snapshotFromMain, evicted: pruneWarmCache(dir, opts.keep) }
}

export type WarmPublishOutcome =
  | { published: true; slot: string; evicted: string[] }
  | { published: false; reason: string }

/** Publish checkout `root`'s buildinfo `from` (typechecked at base commit `sha`) as that SHA's slot. */
export function publishWarmTsbuildinfo(
  root: string,
  from: string,
  sha: string,
  opts: WarmCacheOptions = {},
): WarmPublishOutcome {
  const dir = opts.dir ?? warmTsbuildinfoCacheDir(opts.env ?? process.env)
  const slot = warmSlotFile(dir, sha)
  const r = publish(root, from, slot, sha)
  if (!r.ok) return { published: false, reason: r.reason }
  touch(slot, opts.now ?? Date.now())
  return { published: true, slot, evicted: pruneWarmCache(dir, opts.keep) }
}

function resolveCommit(root: string, ref: string): string {
  const r = spawnSync(
    'git',
    ['rev-parse', '--verify', '--quiet', '--end-of-options', `${ref}^{commit}`],
    {
      cwd: root,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      timeout: GIT_REV_PARSE_TIMEOUT_MS,
      killSignal: 'SIGKILL',
    },
  )
  if (r.error) throw new Error(`git rev-parse ${ref} failed: ${r.error.message}`)
  const sha = r.status === 0 ? r.stdout.trim() : ''
  if (!SHA_RE.test(sha))
    throw new Error(`--base ${JSON.stringify(ref)} does not resolve to a commit in ${root}`)
  return sha
}

function main(argv: string[]): number {
  const [cmd = '', ...rest] = argv
  const { values } = parseArgs({
    args: rest,
    options: {
      root: { type: 'string' },
      base: { type: 'string' },
      local: { type: 'string' },
      from: { type: 'string' },
      dir: { type: 'string' },
      keep: { type: 'string' },
    },
    strict: true,
  })
  const dir = resolve(values.dir ?? warmTsbuildinfoCacheDir())
  const keep = values.keep === undefined ? WARM_TSBUILDINFO_RETAINED_BASES : Number(values.keep)
  if (cmd === 'prune') {
    process.stdout.write(`evicted=${pruneWarmCache(dir, keep).join(',')}\n`)
    return 0
  }
  if (cmd !== 'seed' && cmd !== 'publish')
    throw new Error(`unknown command '${cmd}' (seed | publish | prune)`)
  if (!values.root || !values.base) throw new Error(`${cmd}: --root and --base are required`)
  const root = realpathSync(resolve(values.root))
  const sha = resolveCommit(root, values.base)
  if (cmd === 'seed') {
    const local = resolve(root, values.local ?? '.kovo/tsc.tsbuildinfo')
    const r = seedWarmTsbuildinfo(root, local, sha, { dir, keep })
    if (!r.installed) {
      process.stderr.write(`warm-tsbuildinfo-cache: no warm seed for ${sha}: ${r.reason}\n`)
      process.stdout.write('none\n')
      return 1
    }
    process.stdout.write(
      `installed=${r.slot}${r.snapshotFromMain ? ' (snapshot of host main seed)' : ''} evicted=${r.evicted.join(',')}\n`,
    )
    return 0
  }
  if (!values.from) throw new Error('publish: --from <buildinfo> is required')
  const r = publishWarmTsbuildinfo(root, resolve(root, values.from), sha, { dir, keep })
  if (!r.published) {
    process.stderr.write(`warm-tsbuildinfo-cache: publish ${sha} failed: ${r.reason}\n`)
    return 1
  }
  process.stdout.write(`published=${r.slot} evicted=${r.evicted.join(',')}\n`)
  return 0
}

const entry = process.argv[1]
if (entry && existsSync(entry) && import.meta.url === pathToFileURL(realpathSync(entry)).href) {
  try {
    process.exitCode = main(process.argv.slice(2))
  } catch (err) {
    process.stderr.write(`warm-tsbuildinfo-cache: ${(err as Error).message}\n`)
    process.exitCode = 2
  }
}
