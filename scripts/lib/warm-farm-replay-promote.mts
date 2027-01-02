/**
 * warm-farm-cassette-replay's `promote`: cassette discovery, the secret scan and the pinned pack with its manifest.
 */
import { spawnSync } from 'node:child_process'
import { copyFileSync, existsSync, mkdirSync, readFileSync, readdirSync, renameSync } from 'node:fs'
import { rmSync, statSync, writeFileSync } from 'node:fs'
import { basename, dirname, join, relative } from 'node:path'
import {
  CassetteParseError,
  hasSecretLeak,
  parseCassetteContent,
} from '../../src/server/engine/cassette.ts'
import { EXIT, isDir, redactPath, REPO_ROOT, TARGET_RE } from './warm-farm-replay-args.mts'
import { UsageError } from './warm-farm-replay-args.mts'
import { isCleanTwin } from './arena-pair-eligibility.mts'
import type { PromoteOpts } from './warm-farm-replay-args.mts'
import { deathMapMetrics } from './warm-farm-replay-score.mts'
import type { DeathMapMetrics } from './warm-farm-replay-score.mts'

export const PACK_SCHEMA = 'kovo.warm-farm-cassette-pack/v1'
export const MANIFEST_NAME = 'manifest.json'
/** Finite ceilings (OOM / DoS guards); exceeding one fails loudly, never silently truncates. */
export const MAX_WALK_DEPTH = 4 // kovo-cap: physical:WARM_FARM_CASSETTE_WALK_DEPTH
export const MAX_CASSETTE_BYTES = 32 * 1024 * 1024 // kovo-cap: physical:WARM_FARM_CASSETTE_FILE_BYTES
export const MAX_CASSETTES_PER_TARGET = 256 // kovo-cap: physical:WARM_FARM_CASSETTES_PER_TARGET

export interface CassetteFile {
  src: string
  name: string
  bytes: number
  turns: number
}

export interface SkippedFiles {
  nonCassetteJsonl: number
  otherFiles: number
}

export interface PromoteTarget {
  name: string
  dir: string
  files: CassetteFile[]
  skipped: SkippedFiles
  baseline: DeathMapMetrics | null
}

export interface PackEntry {
  kind: 'clean_twin' | 'vuln'
  cassetteFiles: number
  bytes: number
  turns: number
  files: string[]
  baseline: DeathMapMetrics | null
}

export interface PackManifest {
  schema: string
  promotedAt: string
  sourceSha: string | null
  targets: Record<string, PackEntry>
}

export interface PromoteDeps {
  deathMap?: (dir: string) => Promise<DeathMapMetrics | null>
  now?: () => Date
  readSha?: () => string | null
  write?: (s: string) => unknown
}

/** Runtime artifact trees beside `cassettes/` (deep session/artifact dirs); never cassette sources. */
const NON_CASSETTE_DIRS = new Set([
  'data',
  'agent-sessions',
  'artifacts',
  'credentials',
  'node_modules',
])
export const flatName = (rel: string): string =>
  rel
    .split(/[\\/]/)
    .map(s => s.replace(/[^A-Za-z0-9_.-]+/g, '-'))
    .join('__')

/**
 * Allowlisted cassette discovery under one target dir: `*.jsonl` that parse as V9 cassettes.
 * Everything else (sqlite, logs, credentials, cookies, json reports) is skipped without being read.
 * `<targetDir>/cassettes/` wins when present; fallback walks skip `NON_CASSETTE_DIRS`.
 */
export function discoverCassettes(targetDir: string): {
  found: CassetteFile[]
  skipped: SkippedFiles
} {
  const found: CassetteFile[] = []
  const skipped = { nonCassetteJsonl: 0, otherFiles: 0 }
  const walk = (dir: string, depth: number): void => {
    for (const e of readdirSync(dir, { withFileTypes: true }).sort((a, b) =>
      a.name < b.name ? -1 : 1,
    )) {
      if (e.name.startsWith('.')) continue
      const p = join(dir, e.name)
      if (e.isDirectory()) {
        if (NON_CASSETTE_DIRS.has(e.name)) continue
        if (depth >= MAX_WALK_DEPTH)
          throw new UsageError(`cassette_walk_depth_exceeded: ${basename(targetDir)}`)
        walk(p, depth + 1)
        continue
      }
      if (!e.isFile() || !e.name.endsWith('.jsonl')) {
        skipped.otherFiles++
        continue
      }
      const bytes = statSync(p).size
      if (bytes > MAX_CASSETTE_BYTES)
        throw new UsageError(`cassette_too_large: ${basename(targetDir)}/${flatName(e.name)}`)
      const raw = readFileSync(p, 'utf8')
      let parsed
      try {
        parsed = parseCassetteContent(raw)
      } catch (err) {
        if (
          !(err instanceof SyntaxError) ||
          (err instanceof CassetteParseError && err.manifestSeen)
        )
          throw err // corrupt pinned cassette
        skipped.nonCassetteJsonl++
        continue
      }
      if (!parsed.manifest && parsed.entries.length === 0) {
        skipped.nonCassetteJsonl++
        continue
      }
      const rel = relative(targetDir, p)
      if (hasSecretLeak(raw))
        throw new UsageError(`cassette_secret_leak: ${basename(targetDir)}/${flatName(rel)}`)
      if (found.length >= MAX_CASSETTES_PER_TARGET)
        throw new UsageError(
          `too_many_cassettes: ${basename(targetDir)} > ${MAX_CASSETTES_PER_TARGET}`,
        )
      found.push({ src: p, name: flatName(rel), bytes, turns: parsed.entries.length })
    }
  }
  // Prefer the canonical `--record-cassettes` dir so sibling `data/` trees are never walked.
  const cassetteDir = join(targetDir, 'cassettes')
  if (isDir(cassetteDir)) walk(cassetteDir, 1)
  else walk(targetDir, 0)
  const names = new Set<string>()
  for (const f of found) {
    if (names.has(f.name))
      throw new UsageError(`cassette_name_collision: ${basename(targetDir)}/${f.name}`)
    names.add(f.name)
  }
  return { found, skipped }
}

function defaultReadSha(): string | null {
  const r = spawnSync('git', ['-C', REPO_ROOT, 'rev-parse', 'HEAD'], {
    encoding: 'utf8',
    timeout: 30_000,
  })
  const sha = String(r.stdout ?? '').trim()
  return r.status === 0 && /^[0-9a-f]{40,64}$/.test(sha) ? sha : null
}

export async function planPromote(
  opts: PromoteOpts,
  deps: PromoteDeps = {},
): Promise<{ targets: PromoteTarget[]; manifest: PackManifest }> {
  if (!isDir(opts.runsDir)) throw new UsageError(`runs_dir_not_found: ${basename(opts.runsDir)}`)
  const requested = opts.targets
  const candidates =
    requested ??
    readdirSync(opts.runsDir, { withFileTypes: true })
      .filter(e => e.isDirectory() && !e.name.startsWith('.') && TARGET_RE.test(e.name))
      .map(e => e.name)
      .sort()
  const targets: PromoteTarget[] = []
  for (const name of candidates) {
    const dir = join(opts.runsDir, name)
    if (!isDir(dir)) throw new UsageError(`target_dir_not_found: ${name}`)
    const { found, skipped } = discoverCassettes(dir)
    if (!found.length) {
      if (requested) throw new UsageError(`no_cassettes_for_target: ${name}`)
      continue
    }
    const baseline = await (deps.deathMap ?? deathMapMetrics)(dir)
    targets.push({ name, dir, files: found, skipped, baseline })
  }
  if (!targets.length)
    throw new UsageError('no_cassettes_found: no target dir holds a cassette .jsonl')
  if (existsSync(opts.packDir) && readdirSync(opts.packDir).length > 0) {
    if (!opts.force)
      throw new UsageError('pack_dir_not_empty: pass --force to replace an existing pack')
    if (!existsSync(join(opts.packDir, MANIFEST_NAME)))
      throw new UsageError(
        'pack_dir_not_a_pack: refusing --force on a dir without a pack manifest.json',
      )
  }
  const manifest: PackManifest = {
    schema: PACK_SCHEMA,
    promotedAt: (deps.now ?? (() => new Date()))().toISOString(),
    sourceSha: (deps.readSha ?? defaultReadSha)(),
    targets: Object.fromEntries(
      targets.map(t => [
        t.name,
        {
          kind: isCleanTwin(t.name) ? 'clean_twin' : 'vuln',
          cassetteFiles: t.files.length,
          bytes: t.files.reduce((a, f) => a + f.bytes, 0),
          turns: t.files.reduce((a, f) => a + f.turns, 0),
          files: t.files.map(f => f.name),
          baseline: t.baseline,
        },
      ]),
    ),
  }
  return { targets, manifest }
}

export async function runPromote(opts: PromoteOpts, deps: PromoteDeps = {}): Promise<number> {
  const write = deps.write ?? ((s: string) => process.stdout.write(s))
  const { targets, manifest } = await planPromote(opts, deps)
  if (opts.dryRun) {
    const plan = {
      command: 'promote',
      dryRun: true,
      packDir: redactPath(opts.packDir),
      copies: targets.flatMap(t =>
        t.files.map(f => ({ target: t.name, file: f.name, bytes: f.bytes })),
      ),
      skipped: Object.fromEntries(targets.map(t => [t.name, t.skipped])),
      manifest,
    }
    write(`${JSON.stringify(plan, null, 2)}\n`)
    return EXIT.PASS
  }
  // Stage beside the destination, then swap: a failed copy never leaves a half-written pack.
  const stage = `${opts.packDir}.staging-${process.pid}`
  rmSync(stage, { recursive: true, force: true })
  mkdirSync(stage, { recursive: true, mode: 0o700 })
  try {
    for (const t of targets) {
      mkdirSync(join(stage, t.name), { recursive: true, mode: 0o700 })
      for (const f of t.files) copyFileSync(f.src, join(stage, t.name, f.name))
    }
    writeFileSync(join(stage, MANIFEST_NAME), `${JSON.stringify(manifest, null, 2)}\n`, {
      mode: 0o600,
    })
    rmSync(opts.packDir, { recursive: true, force: true })
    mkdirSync(dirname(opts.packDir), { recursive: true })
    renameSync(stage, opts.packDir)
  } catch (err) {
    rmSync(stage, { recursive: true, force: true })
    throw err
  }
  const n = targets.reduce((a, t) => a + t.files.length, 0)
  write(
    `WARM_FARM_CASSETTE_PACK: promoted ${n} cassette(s) for ${targets.length} target(s) -> ${redactPath(opts.packDir)}\n`,
  )
  return EXIT.PASS
}
