/**
 * tsc-seed: the ONE publisher/installer of incremental-tsc buildinfo seeds shared across worktrees and hosts
 * (worker-gate.sh, gate-strict-scope.sh, wt-new.sh, merge-stream.sh, merge-batch.mjs, remote-tsc-seed.mts).
 *
 * A buildinfo's `fileNames` are relative to the directory tsc wrote it in, and node_modules entries point at the
 * REAL (symlink-resolved) dependency tree, so a seed copied into another worktree needs its paths re-anchored.
 * Instead of guessing from path shapes, `publish()` records where the seed came from in a `<seed>.origin.json`
 * sidecar (TS version, sha256 of the exact buildinfo bytes, realpaths of the origin buildinfo dir, checkout root,
 * node_modules and worker/node_modules) plus an optional `<seed>.sha` stamp of the commit it typechecked.
 * `install()` re-anchors every entry exactly: resolve it against the origin dir, swap the longest matching origin
 * prefix (worker/node_modules, node_modules, root) for the local realpath, and relativize to the local dir.
 *
 * Fail-closed: a seed without a sidecar, with a sidecar for other bytes (`origin_stale`), from another TypeScript
 * version than this checkout's `node_modules/typescript`, or referencing a dependency tree this checkout lacks is
 * rejected (a cold typecheck, never a wrong one). Every outcome is a reason string; nothing throws to callers.
 *
 * CLI (bash callers):
 *   node scripts/lib/tsc-seed.mts install --root <wt> --local <buildinfo> [--keep-newer-local] <seed>...
 *       tries seeds newest-first; prints `installed=<seed>` (exit 0) or `kept-local` (exit 0) or `none` / `rejected`
 *       (exit 1); each rejection goes to stderr as `tsc-seed: rejected <seed>: <reason>`.
 *   node scripts/lib/tsc-seed.mts publish --root <wt> --from <buildinfo> --to <seed> [--sha <commit>]
 *   node scripts/lib/tsc-seed.mts promote --root <wt> --sha <commit> --base <ref>
 *       promotes BOTH host seeds (main <- <wt>/.kovo/tsc.tsbuildinfo, strict <- <wt>/.kovo/tsc-strict.tsbuildinfo)
 */
import { createHash } from 'node:crypto'
import {
  existsSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, posix, resolve, sep } from 'node:path'
import { pathToFileURL } from 'node:url'

type Env = Record<string, string | undefined>
export const ORIGIN_SUFFIX = '.origin.json'
const ORIGIN_SCHEMA = 'kovo-tsc-origin-v1'

/** Realpaths (POSIX separators) anchoring one buildinfo's relative `fileNames`. */
export type OriginPaths = {
  dir: string
  rootReal: string
  nmReal: string | null
  wnmReal: string | null
}
type TscOrigin = OriginPaths & { schema: typeof ORIGIN_SCHEMA; tsVersion: string; sha256: string }
type Buildinfo = { version: string; fileNames: unknown[] } & Record<string, unknown>
type Parsed<T> = { ok: true; value: T } | { ok: false; reason: string }
export type SeedPromotion = { promoted: boolean; reason: string; file: string }
type InstallOutcome = { installed: true; seed: string } | { installed: false; reason: string }

const toPosix = (p: string): string => p.split(sep).join('/')
const sha256 = (raw: string): string => createHash('sha256').update(raw).digest('hex')
const errCode = (err: unknown): string => {
  const e = err as NodeJS.ErrnoException | null
  return e?.code ?? e?.name ?? 'error'
}

/** Host seed files: `main` (merge-promoted tip), `strict` (scoped strict lane). */
export function hostTscSeedFiles(env: Env = process.env): Record<'main' | 'strict', string> {
  const dir = env.KOVO_TSC_CACHE_DIR || join(homedir(), '.cache', 'kovo')
  return {
    main: env.KOVO_TSC_CACHE_FILE || join(dir, 'main.tsbuildinfo'),
    strict: env.KOVO_STRICT_CACHE_FILE || join(dir, 'strict.tsbuildinfo'),
  }
}

/** Why `raw` is not a usable incremental buildinfo (null = usable): JSON with a TS `version` + NON-EMPTY `fileNames`. */
export function buildinfoDefect(raw: string): string | null {
  const parsed = parseBuildinfo(raw)
  return parsed.ok ? null : parsed.reason
}

function parseBuildinfo(raw: string): Parsed<Buildinfo> {
  let data: unknown
  try {
    data = JSON.parse(raw)
  } catch {
    return { ok: false, reason: 'invalid_json' }
  }
  if (!data || typeof data !== 'object' || Array.isArray(data))
    return { ok: false, reason: 'not_an_object' }
  const d = data as Record<string, unknown>
  if (typeof d.version !== 'string' || d.version.length === 0)
    return { ok: false, reason: 'missing_version' }
  if (!Array.isArray(d.fileNames) || d.fileNames.length === 0)
    return { ok: false, reason: 'empty_file_names' }
  return { ok: true, value: d as Buildinfo }
}

function readText(file: string): Parsed<string> {
  try {
    return { ok: true, value: readFileSync(file, 'utf8') }
  } catch (err) {
    const code = errCode(err)
    return { ok: false, reason: code === 'ENOENT' ? 'missing' : `unreadable:${code}` }
  }
}

const realOrNull = (p: string): string | null => (existsSync(p) ? toPosix(realpathSync(p)) : null)

/** Realpath anchors of `buildinfoFile` (its dir is created) inside checkout `root`. */
export function localOriginPaths(root: string, buildinfoFile: string): OriginPaths {
  mkdirSync(dirname(buildinfoFile), { recursive: true })
  return {
    dir: toPosix(realpathSync(dirname(buildinfoFile))),
    rootReal: toPosix(realpathSync(root)),
    nmReal: realOrNull(join(root, 'node_modules')),
    wnmReal: realOrNull(join(root, 'worker', 'node_modules')),
  }
}

const absOrNull = (v: unknown): v is string | null =>
  v === null || (typeof v === 'string' && v.startsWith('/'))

/** `key=value` lines (remote-tsc-seed pull-back) -> OriginPaths; an empty value means "absent". */
export function parseOriginPathLines(text: string): Parsed<OriginPaths> {
  const kv = new Map<string, string>()
  for (const line of text.split('\n')) {
    const eq = line.indexOf('=')
    if (eq > 0) kv.set(line.slice(0, eq), line.slice(eq + 1))
  }
  const opt = (k: string): string | null => kv.get(k) || null
  const paths = {
    dir: kv.get('dir') ?? '',
    rootReal: kv.get('rootReal') ?? '',
    nmReal: opt('nmReal'),
    wnmReal: opt('wnmReal'),
  }
  return validPaths(paths)
    ? { ok: true, value: paths }
    : { ok: false, reason: 'invalid_origin_paths' }
}

function validPaths(p: Record<string, unknown>): boolean {
  return (
    typeof p.dir === 'string' &&
    p.dir.startsWith('/') &&
    typeof p.rootReal === 'string' &&
    p.rootReal.startsWith('/') &&
    absOrNull(p.nmReal) &&
    absOrNull(p.wnmReal)
  )
}

function readOrigin(seed: string, raw: string, tsVersion: string): Parsed<TscOrigin> {
  const text = readText(`${seed}${ORIGIN_SUFFIX}`)
  if (!text.ok)
    return {
      ok: false,
      reason: text.reason === 'missing' ? 'missing_origin' : `origin_${text.reason}`,
    }
  let o: Record<string, unknown>
  try {
    o = JSON.parse(text.value) as Record<string, unknown>
  } catch {
    return { ok: false, reason: 'invalid_origin' }
  }
  if (!o || o.schema !== ORIGIN_SCHEMA || typeof o.tsVersion !== 'string' || !validPaths(o))
    return { ok: false, reason: 'invalid_origin' }
  if (o.sha256 !== sha256(raw)) return { ok: false, reason: 'origin_stale' }
  if (o.tsVersion !== tsVersion) return { ok: false, reason: 'origin_ts_version_mismatch' }
  return { ok: true, value: o as TscOrigin }
}

/** A self-consistent seed pair (usable buildinfo + origin sidecar for exactly those bytes), e.g. for remote shipping. */
export function readSeedPair(seed: string): Parsed<{ raw: string; origin: string }> {
  const raw = readText(seed)
  if (!raw.ok) return raw
  const parsed = parseBuildinfo(raw.value)
  if (!parsed.ok) return parsed
  const origin = readOrigin(seed, raw.value, parsed.value.version)
  return origin.ok
    ? { ok: true, value: { raw: raw.value, origin: JSON.stringify(origin.value) } }
    : origin
}

/** Atomic tmp+rename write of `text` to `file`. */
function writeAtomic(file: string, text: string): void {
  const tmp = `${file}.tmp.${process.pid}`
  try {
    writeFileSync(tmp, text)
    renameSync(tmp, file)
  } catch (err) {
    rmSync(tmp, { force: true })
    throw err
  }
}

/**
 * Publish buildinfo bytes `raw` (written by tsc under `paths.dir`) to seed file `to` with its origin sidecar and,
 * when `sha` is given, a `.sha` stamp (a stale stamp is removed otherwise). Degenerate buildinfo is never published.
 */
export function publishRaw(
  raw: string,
  to: string,
  paths: OriginPaths,
  sha: string | null,
): Parsed<string> {
  const parsed = parseBuildinfo(raw)
  if (!parsed.ok) return { ok: false, reason: `degenerate_buildinfo:${parsed.reason}` }
  const origin: TscOrigin = {
    schema: ORIGIN_SCHEMA,
    tsVersion: parsed.value.version,
    sha256: sha256(raw),
    ...paths,
  }
  try {
    mkdirSync(dirname(to), { recursive: true })
    writeAtomic(to, raw)
    writeAtomic(`${to}${ORIGIN_SUFFIX}`, `${JSON.stringify(origin)}\n`)
    if (sha) writeAtomic(`${to}.sha`, `${sha}\n`)
    else rmSync(`${to}.sha`, { force: true })
    return { ok: true, value: to }
  } catch (err) {
    return { ok: false, reason: `publish_failed:${errCode(err)}` }
  }
}

/**
 * Publish the buildinfo `from` of checkout `root` to seed file `to` (see publishRaw). The buildinfo's TypeScript
 * version must be exactly the checkout's installed `node_modules/typescript` (the compiler that wrote it): a seed
 * every installer would reject never replaces a usable one.
 */
export function publish(
  root: string,
  from: string,
  to: string,
  sha: string | null,
): Parsed<string> {
  const raw = readText(from)
  if (!raw.ok) return { ok: false, reason: raw.reason === 'missing' ? 'no_buildinfo' : raw.reason }
  const parsed = parseBuildinfo(raw.value)
  if (!parsed.ok) return { ok: false, reason: `degenerate_buildinfo:${parsed.reason}` }
  const tsVersion = localTsVersion(root)
  if (parsed.value.version !== tsVersion)
    return {
      ok: false,
      reason: `ts_version_mismatch:${parsed.value.version}!=${tsVersion ?? 'none'}`,
    }
  return publishRaw(raw.value, to, localOriginPaths(root, from), sha)
}

/** A host seed slot (hostTscSeedFiles) and the checkout-local buildinfo a green gate leaves for it. */
export type SeedSlot = 'main' | 'strict'
export const LOCAL_SEED_BUILDINFO: Readonly<Record<SeedSlot, string>> = Object.freeze({
  main: join('.kovo', 'tsc.tsbuildinfo'),
  strict: join('.kovo', 'tsc-strict.tsbuildinfo'),
})

/**
 * Promote a green gate's buildinfo to host seed `slot` — only for a `main` base unless KOVO_TSC_CACHE_FILE names an
 * explicit seed file. Both slots refresh on every promotion path (merge-batch, merge-stream, the remote pull-back), so
 * neither host seed goes stale while the other advances. Only the main seed gets the `.sha` exactness stamp of
 * `tipSha` (the gate typecheck wrote it for exactly that commit); the strict seed stays unstamped, like
 * gate-strict-scope.sh's own publish: its lane may have left it from an earlier run in a reused slot.
 */
export function promoteHostSeed(
  slot: SeedSlot,
  source: { raw: string; paths: OriginPaths } | { root: string; from: string },
  tipSha: string,
  baseRef: string,
  env: Env = process.env,
): SeedPromotion {
  const file = hostTscSeedFiles(env)[slot]
  if (baseRef !== 'main' && !env.KOVO_TSC_CACHE_FILE)
    return { promoted: false, reason: 'non_main_base', file }
  const stamp = slot === 'main' ? tipSha : null
  const r =
    'raw' in source
      ? publishRaw(source.raw, file, source.paths, stamp)
      : publish(source.root, source.from, file, stamp)
  return r.ok ? { promoted: true, reason: '', file } : { promoted: false, reason: r.reason, file }
}

/** Promote both host seeds from checkout `root`'s gate buildinfo (LOCAL_SEED_BUILDINFO), one outcome per slot. */
export function promoteCheckoutSeeds(
  root: string,
  tipSha: string,
  baseRef: string,
  env: Env = process.env,
): Record<SeedSlot, SeedPromotion> {
  const one = (slot: SeedSlot) =>
    promoteHostSeed(
      slot,
      { root, from: join(root, LOCAL_SEED_BUILDINFO[slot]) },
      tipSha,
      baseRef,
      env,
    )
  return { main: one('main'), strict: one('strict') }
}

function localTsVersion(root: string): string | null {
  const pkg = readText(join(root, 'node_modules', 'typescript', 'package.json'))
  if (!pkg.ok) return null
  try {
    const v = (JSON.parse(pkg.value) as { version?: unknown }).version
    return typeof v === 'string' && v ? v : null
  } catch {
    return null
  }
}

/** Re-anchor one entry: origin-absolute -> longest matching origin prefix swapped for its local realpath. */
function remapEntry(entry: string, origin: TscOrigin, local: OriginPaths): Parsed<string> {
  const abs = posix.resolve(origin.dir, entry)
  type Anchor = { label: string; from: string; to: string | null }
  const candidates: { label: string; from: string | null; to: string | null }[] = [
    { label: 'worker_node_modules', from: origin.wnmReal, to: local.wnmReal },
    { label: 'node_modules', from: origin.nmReal, to: local.nmReal },
    { label: 'root', from: origin.rootReal, to: local.rootReal },
  ]
  const anchors = candidates
    .filter((a): a is Anchor => a.from !== null)
    .sort((a, b) => b.from.length - a.from.length)
  for (const { label, from, to } of anchors) {
    if (abs !== from && !abs.startsWith(`${from}/`)) continue
    if (to === null) return { ok: false, reason: `local_${label}_missing` }
    return { ok: true, value: posix.relative(local.dir, `${to}${abs.slice(from.length)}`) }
  }
  return { ok: true, value: posix.relative(local.dir, abs) }
}

/** Validate seed `seed` + its origin and atomically install it, re-anchored, as `localFile` of checkout `root`. */
export function install(seed: string, localFile: string, root: string): InstallOutcome {
  const raw = readText(seed)
  if (!raw.ok) return { installed: false, reason: raw.reason }
  const parsed = parseBuildinfo(raw.value)
  if (!parsed.ok) return { installed: false, reason: parsed.reason }
  const tsVersion = localTsVersion(root)
  if (tsVersion === null) return { installed: false, reason: 'local_typescript_missing' }
  if (parsed.value.version !== tsVersion)
    return { installed: false, reason: `ts_version_mismatch:${parsed.value.version}!=${tsVersion}` }
  const origin = readOrigin(seed, raw.value, tsVersion)
  if (!origin.ok) return { installed: false, reason: origin.reason }
  const local = localOriginPaths(root, localFile)
  const fileNames: unknown[] = []
  for (const entry of parsed.value.fileNames) {
    if (typeof entry !== 'string') {
      fileNames.push(entry)
      continue
    }
    const mapped = remapEntry(entry, origin.value, local)
    if (!mapped.ok) return { installed: false, reason: mapped.reason }
    fileNames.push(mapped.value)
  }
  try {
    writeAtomic(localFile, JSON.stringify({ ...parsed.value, fileNames }))
  } catch (err) {
    return { installed: false, reason: `install_failed:${errCode(err)}` }
  }
  return { installed: true, seed }
}

const mtimeMs = (f: string): number => (existsSync(f) ? statSync(f).mtimeMs : -1)

type InstallChoice = 'none' | 'rejected' | 'kept-local' | `installed=${string}`
/**
 * Install the newest usable seed among `seeds` (missing ones and `localFile` itself are skipped). With
 * `keepNewerLocal`, an existing local buildinfo at least as new as every candidate is kept.
 */
export function installNewest(
  seeds: readonly string[],
  localFile: string,
  root: string,
  opts: { keepNewerLocal: boolean; onReject: (seed: string, reason: string) => void },
): InstallChoice {
  const self = existsSync(localFile) ? realpathSync(localFile) : ''
  const present = [...new Set(seeds)].filter(s => existsSync(s) && realpathSync(s) !== self)
  if (present.length === 0) return 'none'
  const ordered = present.sort((a, b) => mtimeMs(b) - mtimeMs(a))
  if (opts.keepNewerLocal && mtimeMs(localFile) >= mtimeMs(ordered[0]!)) return 'kept-local'
  for (const seed of ordered) {
    const r = install(seed, localFile, root)
    if (r.installed) return `installed=${seed}`
    opts.onReject(seed, r.reason)
  }
  return 'rejected'
}

function parseCli(argv: string[]): {
  cmd: string
  flags: Map<string, string>
  bools: Set<string>
  rest: string[]
} {
  const [cmd = '', ...args] = argv
  const flags = new Map<string, string>()
  const bools = new Set<string>()
  const rest: string[] = []
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!
    if (a === '--keep-newer-local') bools.add(a)
    else if (a.startsWith('--') && i + 1 < args.length) flags.set(a.slice(2), args[++i]!)
    else rest.push(a)
  }
  return { cmd, flags, bools, rest }
}

function main(argv: string[]): number {
  const { cmd, flags, bools, rest } = parseCli(argv)
  const need = (k: string): string => {
    const v = flags.get(k)
    if (!v) throw new Error(`tsc-seed ${cmd}: missing --${k}`)
    return resolve(v)
  }
  if (cmd === 'install') {
    const onReject = (seed: string, reason: string) =>
      process.stderr.write(`tsc-seed: rejected ${seed}: ${reason}\n`)
    const choice = installNewest(
      rest.map(s => resolve(s)),
      need('local'),
      need('root'),
      { keepNewerLocal: bools.has('--keep-newer-local'), onReject },
    )
    process.stdout.write(`${choice}\n`)
    return choice === 'none' || choice === 'rejected' ? 1 : 0
  }
  if (cmd === 'publish') {
    const r = publish(need('root'), need('from'), need('to'), flags.get('sha') ?? null)
    if (!r.ok) process.stderr.write(`tsc-seed: publish ${flags.get('to')} failed: ${r.reason}\n`)
    return r.ok ? 0 : 1
  }
  if (cmd === 'promote') {
    const sha = flags.get('sha') ?? ''
    if (!/^[0-9a-f]{40,64}$/.test(sha))
      throw new Error('tsc-seed promote: --sha must be a full commit id')
    const seeds = promoteCheckoutSeeds(need('root'), sha, flags.get('base') ?? '')
    for (const [slot, r] of Object.entries(seeds)) {
      const line = `${slot}: promoted=${r.promoted}${r.reason ? ` reason=${r.reason}` : ''} file=${r.file}\n`
      // A non-main base is policy and a slot without a buildinfo is no refresh; every other skip is surfaced.
      const quiet = r.promoted || r.reason === 'non_main_base' || r.reason === 'no_buildinfo'
      ;(quiet ? process.stdout : process.stderr).write(line)
    }
    return seeds.main.promoted ? 0 : 1
  }
  throw new Error(`tsc-seed: unknown command '${cmd}' (install | publish | promote)`)
}

// realpath: node resolves a symlinked entry script, so import.meta.url never names the link itself.
// argv[1] is a plain argument (not a script) under `node -e` importers, so only realpath an existing path.
const entry = process.argv[1]
if (entry && existsSync(entry) && import.meta.url === pathToFileURL(realpathSync(entry)).href) {
  try {
    process.exitCode = main(process.argv.slice(2))
  } catch (err) {
    process.stderr.write(`${(err as Error).message}\n`)
    process.exitCode = 2
  }
}
