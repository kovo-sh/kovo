/**
 * Proof-GT cassette sync to every LAN pool worker (PROOF-GT-10X-RESET a): the coordinator's recorded bundles
 * (`latest.jsonl.gz`, `rep12-latest.jsonl.gz`, every `micro*-*.jsonl.gz`) under `~/.cache/kovo/proof-gt-cassettes/`
 * land in the same dir on each non-`local` pool node, so a worker replays them with `scripts/proof-gt-replay.mts`
 * (the remote prelude exports `KOVO_PROOF_GT_CASSETTES_DIR`) and the prove-flip gate finds them.
 *
 * Host layout: each alias (`latest.jsonl.gz`) is a symlink to an immutable `bundles/<sha256-16>.jsonl.gz`;
 * `manifest.json` records every alias of the last sync with its full content sha256.
 *
 * Per host: one `ssh` probe hashes the published manifest and bundles and reads the alias links; when all of them match
 * the local manifest the host is `unchanged` (no transfer). Otherwise the bundles the host lacks are rsynced to a private
 * `.incoming-<uuid>/`, then one publish script, under the host's `flock`, checks every staged file against the manifest
 * and only then swaps each alias (`ln -s` + `mv -T`, i.e. rename(2)), writing the manifest last. A digest mismatch swaps
 * nothing. The bundles of the previous two manifests stay on disk, so a reader that resolved an alias before the swap
 * (scripts/lib/proof-gt-bundle-pin.mts) finishes on the bytes it started with.
 *
 * CLI (`scripts/sync-proof-gt-cassettes.sh` execs it): `node scripts/lib/pool-cassette-sync.mts [<file>...]`
 * (default: the bundle set above). One `SYNC_OK <host> manifest=<sha256-16>[ (unchanged)]` or
 * `SYNC_FAIL <host> step=<s> exit=<n>` line
 * per host, then `SYNC_SUMMARY ok=<n> fail=<n>`. Exit 0 all ok, 1 any host failed, 2 usage / missing file /
 * registry error. Env: KOVO_POOL_CONFIG (explicit compute-pool.json), KOVO_SSH_BIN, KOVO_RSYNC_BIN,
 * KOVO_SSH_CONNECT_TIMEOUT (default 10).
 *
 * Bounded transport: every ssh carries `ConnectTimeout` + `ServerAliveInterval=15`/`ServerAliveCountMax=2`, rsync
 * carries `--timeout=30` (I/O idle), and each child has a wall-clock kill (`SSH_CALL_TIMEOUT_MS` per ssh call,
 * `RSYNC_WALL_TIMEOUT_MS` per rsync). A killed child is `SYNC_FAIL <host> step=<s> exit=timeout`, so one stuck
 * worker never hangs the dispatch or the prove-flip gate.
 */
import { execFile } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { existsSync, readdirSync, readFileSync, realpathSync, statSync } from 'node:fs'
import { homedir } from 'node:os'
import { basename, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { PROOF_GT_CASSETTES_REL } from './kovo-paths.mts'
import { loadPoolConfig } from './pool-registry.mts'
import { bundleFileName, PROOF_GT_BUNDLES_DIR, sha256Hex } from './proof-gt-bundle-pin.mts'
import { shellQuote } from './shell-quote.mts'

type Env = Readonly<Record<string, string | undefined>>
/** Serialises publishes on one host. The kernel drops an flock with its holder, so a dead publisher never blocks. */
const HOST_LOCK = '.kovo-cassette-sync.lock'
/** How long a publish waits for another coordinator's publish (below the ssh call's own wall clock). */
const HOST_LOCK_WAIT_SEC = 30
const SYNC_BUFFER = 4 << 20
/** Wall-clock kill for one ssh probe / publish. */
const SSH_CALL_TIMEOUT_MS = 60_000
/** Wall-clock kill for one rsync of the bundle set (the `--timeout` idle bound catches a stalled stream sooner). */
const RSYNC_WALL_TIMEOUT_MS = 600_000
/** rsync `--timeout` (seconds of I/O idle before rsync exits on its own). */
const RSYNC_IO_TIMEOUT_SEC = 30
/** ssh keepalive: a silent peer is dropped after two missed probes (`ServerAliveCountMax=2`). */
const SSH_ALIVE_INTERVAL_SEC = 15
/** The exit a wall-clock-killed child reports. */
const TIMEOUT_EXIT = 'timeout'

/** A Proof-GT bundle the sync carries: `latest`, `rep12-latest`, or a `micro*-*` bundle (`.jsonl.gz`). */
function isProofGtBundleName(name: string): boolean {
  if (!name.endsWith('.jsonl.gz')) return false
  if (name === 'latest.jsonl.gz' || name === 'rep12-latest.jsonl.gz') return true
  return name.startsWith('micro') && name.includes('-')
}

/** The coordinator's bundle dir (`$HOME/.cache/kovo/proof-gt-cassettes`). */
const localCassetteDir = (env: Env): string => join(env.HOME || homedir(), PROOF_GT_CASSETTES_REL)

/** The bundle files in `dir` the sync carries (sorted absolute paths; none when the dir is absent). */
function proofGtBundleFiles(dir: string): string[] {
  if (!existsSync(dir)) return []
  return readdirSync(dir)
    .filter(isProofGtBundleName)
    .sort()
    .map(n => join(dir, n))
    .filter(f => statSync(f).isFile())
}

/** One alias of the bundle set: the local file it resolves to now, and the immutable bundle it publishes. */
interface BundleEntry {
  readonly alias: string
  readonly source: string
  readonly sha256: string
  readonly bundle: string
}
interface BundleSet {
  readonly entries: readonly BundleEntry[]
  /** The exact `manifest.json` text, and its sha256 (the identity of the set). */
  readonly manifest: string
  readonly manifestSha256: string
}

/** Aliases are spliced into remote shell text, so only a plain file name is accepted. */
const ALIAS_RE = /^[A-Za-z0-9_][A-Za-z0-9_.-]*\.jsonl(?:\.gz)?$/

/** Hash the content of `files` into the set to publish; throws on an unreadable file, bad name or duplicate alias. */
function describeBundles(files: readonly string[]): BundleSet {
  const entries = files.map((file): BundleEntry => {
    const alias = basename(file)
    if (!ALIAS_RE.test(alias)) throw new Error(`${file}: not a .jsonl[.gz] cassette bundle name`)
    // Resolve first: a local alias swapped after this line still transfers the bytes hashed here.
    const source = realpathSync(file)
    const sha256 = sha256Hex(readFileSync(source))
    return { alias, source, sha256, bundle: bundleFileName(sha256, alias) }
  })
  if (new Set(entries.map(e => e.alias)).size !== entries.length)
    throw new Error('two cassette files share one name')
  const manifest = `${JSON.stringify(
    {
      schema: 'proof_gt_bundle_manifest_v1',
      bundles: entries.map(({ alias, bundle, sha256 }) => ({ alias, bundle, sha256 })),
    },
    null,
    2,
  )}\n`
  return { entries, manifest, manifestSha256: sha256Hex(manifest) }
}

type SyncStep = 'probe' | 'rsync' | 'publish'
export type HostSyncOutcome =
  | { readonly kind: 'unchanged'; readonly host: string; readonly manifestSha256: string }
  | { readonly kind: 'synced'; readonly host: string; readonly manifestSha256: string }
  | {
      readonly kind: 'failed'
      readonly host: string
      readonly step: SyncStep
      readonly exit: string
      readonly stderr: string
    }
interface SyncTools {
  readonly ssh: string
  readonly rsync: string
  readonly connectTimeoutSec: string
}
export interface RunResult {
  /** `0` on success; the exit code, or the spawn error code (e.g. `ENOENT`) / signal. */
  readonly exit: string
  readonly stdout: string
  readonly stderr: string
}
/** Run one transport child, killed after `timeoutMs` (a kill reports exit `timeout`). */
export type SyncRun = (
  cmd: string,
  args: readonly string[],
  timeoutMs: number,
) => Promise<RunResult>

const syncToolsOf = (env: Env): SyncTools => ({
  ssh: env.KOVO_SSH_BIN || 'ssh',
  rsync: env.KOVO_RSYNC_BIN || 'rsync',
  connectTimeoutSec: env.KOVO_SSH_CONNECT_TIMEOUT || '10',
})

const defaultSyncRun: SyncRun = (cmd, args, timeoutMs) =>
  new Promise(done => {
    execFile(
      cmd,
      [...args],
      { encoding: 'utf8', maxBuffer: SYNC_BUFFER, timeout: timeoutMs, killSignal: 'SIGKILL' },
      (err, stdout, stderr) => {
        const killed = err !== null && (err as { killed?: unknown }).killed === true
        const code = !err
          ? 0
          : killed
            ? TIMEOUT_EXIT
            : ((err as { code?: unknown }).code ?? err.signal ?? 'error')
        done({ exit: String(code), stdout: String(stdout ?? ''), stderr: String(stderr ?? '') })
      },
    )
  })

/** The bounded ssh argv every probe / rsync transport / publish uses. */
const sshArgv = (tools: SyncTools): string[] => [
  tools.ssh,
  '-o',
  'BatchMode=yes',
  '-o',
  `ConnectTimeout=${tools.connectTimeoutSec}`,
  '-o',
  `ServerAliveInterval=${SSH_ALIVE_INTERVAL_SEC}`,
  '-o',
  'ServerAliveCountMax=2',
]

const REMOTE_DIR = `~/${PROOF_GT_CASSETTES_REL}`

/** The state lines a host prints when it already serves `set`; the probe prints its actual ones. */
const manifestLine = (set: BundleSet): string => `manifest ${set.manifestSha256}`
const bundleLine = (e: BundleEntry): string => `bundle ${e.bundle} ${e.sha256}`
const aliasLine = (e: BundleEntry): string => `alias ${e.alias} ${PROOF_GT_BUNDLES_DIR}/${e.bundle}`

/** Print the host's manifest digest, the digest of each expected bundle it holds, and each alias's link target. */
function probeScript(set: BundleSet): string {
  const bundles = [...new Set(set.entries.map(e => e.bundle))].join(' ')
  const aliases = set.entries.map(e => e.alias).join(' ')
  return [
    `mkdir -p ${REMOTE_DIR} && cd ${REMOTE_DIR} || exit 1`,
    'if [ -f manifest.json ]; then echo "manifest $(sha256sum < manifest.json | cut -c1-64)"; fi',
    `for b in ${bundles}; do if [ -f "${PROOF_GT_BUNDLES_DIR}/$b" ]; then ` +
      `echo "bundle $b $(sha256sum < "${PROOF_GT_BUNDLES_DIR}/$b" | cut -c1-64)"; fi; done`,
    `for a in ${aliases}; do if [ -L "$a" ]; then echo "alias $a $(readlink "$a")"; fi; done`,
    'exit 0',
  ].join('; ')
}

/** Verify every bundle, then swap the aliases, then commit the manifest; prints `published <sha>` only at the end. */
function publishScript(set: BundleSet, incoming: string): string {
  const staleMinutes = Math.ceil((2 * RSYNC_WALL_TIMEOUT_MS) / 60_000)
  const lines = [
    'set -eu',
    'umask 077',
    `cd ${REMOTE_DIR}`,
    `incoming=${incoming}`,
    `trap 'rm -rf -- "$incoming"' EXIT`,
    `exec 9>${HOST_LOCK}`,
    `flock -w ${HOST_LOCK_WAIT_SEC} 9 || { echo "another publish holds ${HOST_LOCK}" >&2; exit 75; }`,
    `mkdir -p ${PROOF_GT_BUNDLES_DIR}`,
    'verify() {',
    '  [ -f "$2" ] && [ "$(sha256sum < "$2" | cut -c1-64)" = "$1" ] && return 0',
    '  echo "manifest mismatch: $2 is not sha256=$1" >&2; exit 65',
    '}',
    // stage <sha256> <bundle> <incoming name>: a bundle the host already held was never sent.
    'stage() {',
    `  if [ -f "$incoming/$3" ]; then verify "$1" "$incoming/$3"; mv -f -- "$incoming/$3" "${PROOF_GT_BUNDLES_DIR}/$2"`,
    `  else verify "$1" "${PROOF_GT_BUNDLES_DIR}/$2"; fi`,
    '}',
    `swap() { ln -sfn "${PROOF_GT_BUNDLES_DIR}/$2" ".swap.$1"; mv -Tf -- ".swap.$1" "$1"; }`,
    ...set.entries.map(e => `stage ${e.sha256} ${e.bundle} ${shellQuote(basename(e.source))}`),
    ...set.entries.map(e => `swap ${e.alias} ${e.bundle}`),
    `printf '%s' ${shellQuote(set.manifest)} > .swap.manifest.json`,
    'if ! cmp -s .swap.manifest.json manifest.json; then',
    '  if [ -f manifest.1.json ]; then mv -f manifest.1.json manifest.2.json; fi',
    '  if [ -f manifest.json ]; then cp -f manifest.json manifest.1.json; fi',
    'fi',
    'mv -f .swap.manifest.json manifest.json',
    // Keep what a live alias or one of the last three manifests names.
    'live=$(for a in *.jsonl *.jsonl.gz; do if [ -L "$a" ]; then readlink "$a"; fi; done)',
    `for b in ${PROOF_GT_BUNDLES_DIR}/*; do`,
    '  if printf "%s\\n" "$live" | grep -qxF -- "$b"; then continue; fi',
    '  if cat manifest.json manifest.[12].json 2>/dev/null | grep -F -- "\\"${b##*/}\\"" >/dev/null; then continue; fi',
    '  rm -f -- "$b"',
    'done',
    'rm -f .kovo-cassette-sync', // the retired size+mtime sentinel
    // A staging dir older than any live rsync can be belongs to a dead coordinator.
    `find . -maxdepth 1 -name '.incoming-*' -mmin +${staleMinutes} -exec rm -rf -- {} +`,
    `echo ${shellQuote(`published ${set.manifestSha256}`)}`,
  ]
  return `sh -c ${shellQuote(lines.join('\n'))}`
}

/** One host: probe; on any difference stage the bundles it lacks, then verify and publish them. */
async function syncHost(
  host: string,
  set: BundleSet,
  tools: SyncTools,
  run: SyncRun,
): Promise<HostSyncOutcome> {
  const ssh = sshArgv(tools)
  const onHost = (script: string) =>
    run(ssh[0]!, [...ssh.slice(1), host, script], SSH_CALL_TIMEOUT_MS)
  const fail = (step: SyncStep, r: RunResult): HostSyncOutcome => ({
    kind: 'failed',
    host,
    step,
    exit: r.exit,
    stderr: r.stderr.trim(),
  })
  const { manifestSha256 } = set
  const seen = await onHost(probeScript(set))
  if (seen.exit !== '0') return fail('probe', seen)
  const state = new Set(seen.stdout.split('\n'))
  const missing = set.entries.filter(e => !state.has(bundleLine(e)))
  if (
    missing.length === 0 &&
    state.has(manifestLine(set)) &&
    set.entries.every(e => state.has(aliasLine(e)))
  )
    return { kind: 'unchanged', host, manifestSha256 }

  const incoming = `.incoming-${randomUUID()}`
  if (missing.length > 0) {
    const copied = await run(
      tools.rsync,
      [
        '-az',
        `--timeout=${RSYNC_IO_TIMEOUT_SEC}`,
        '-e',
        ssh.join(' '),
        ...new Set(missing.map(e => e.source)),
        `${host}:${PROOF_GT_CASSETTES_REL}/${incoming}/`,
      ],
      RSYNC_WALL_TIMEOUT_MS,
    )
    if (copied.exit !== '0') {
      const swept = await onHost(`rm -rf ${REMOTE_DIR}/${incoming}`)
      const left = swept.exit === '0' ? '' : `\nleft ${incoming} behind (exit ${swept.exit})`
      return fail('rsync', { ...copied, stderr: `${copied.stderr.trim()}${left}` })
    }
  }
  const published = await onHost(publishScript(set, incoming))
  if (published.exit !== '0') return fail('publish', published)
  // Exit 0 alone proves nothing (a login shell can swallow the script): the host must name the manifest it serves.
  return published.stdout.split('\n').includes(`published ${manifestSha256}`)
    ? { kind: 'synced', host, manifestSha256 }
    : fail('publish', { ...published, exit: 'unconfirmed' })
}

/** Every non-`local` pool node's ssh target (KOVO_POOL_CONFIG names an explicit registry file). */
function poolSyncHosts(env: Env): string[] {
  const explicit = env.KOVO_POOL_CONFIG
  const nodes = explicit
    ? loadPoolConfig({
        env: {},
        exists: () => true,
        readFile: () => readFileSync(explicit, 'utf8'),
      })
    : loadPoolConfig({ env: { ...env } })
  return nodes.filter(n => !n.local).map(n => n.host ?? n.name)
}

/** Sync `set` to every host in parallel; one outcome per host, in host order. */
function syncCassettesToHosts(
  hosts: readonly string[],
  set: BundleSet,
  deps: { tools: SyncTools; run?: SyncRun },
): Promise<HostSyncOutcome[]> {
  const run = deps.run ?? defaultSyncRun
  return Promise.all(hosts.map(h => syncHost(h, set, deps.tools, run)))
}

function formatHostSync(o: HostSyncOutcome): string {
  switch (o.kind) {
    case 'synced':
      return `SYNC_OK ${o.host} manifest=${o.manifestSha256.slice(0, 16)}`
    case 'unchanged':
      return `SYNC_OK ${o.host} manifest=${o.manifestSha256.slice(0, 16)} (unchanged)`
    case 'failed':
      return `SYNC_FAIL ${o.host} step=${o.step} exit=${o.exit}`
    default:
      return assertNever(o)
  }
}

function assertNever(x: never): never {
  throw new Error(`pool-cassette-sync: unhandled outcome ${JSON.stringify(x)}`)
}

/**
 * Dispatch hook: before a batch with Proof-GT jobs runs, push the coordinator's bundles to every pool worker.
 * A sync fault never blocks the dispatch (each host is logged); the prove-flip gate fails closed on a node
 * without a bundle.
 */
export async function syncProofGtCassettesForJobs(
  jobs: readonly unknown[],
  needs: (job: unknown) => boolean,
  deps: { env: Env; say: (line: string) => void; run?: SyncRun; hosts?: readonly string[] },
): Promise<readonly HostSyncOutcome[] | null> {
  const wanted = jobs.filter(needs).length
  if (wanted === 0) return null
  const files = proofGtBundleFiles(localCassetteDir(deps.env))
  if (files.length === 0) {
    deps.say(`[kovo-dispatch] PROOF_GT_CASSETTE_SYNC skipped=no-local-bundle jobs=${wanted}`)
    return []
  }
  let set: BundleSet
  try {
    set = describeBundles(files)
  } catch (err) {
    deps.say(`[kovo-dispatch] PROOF_GT_CASSETTE_SYNC fail=local-bundle ${(err as Error).message}`)
    return []
  }
  let hosts: readonly string[]
  try {
    hosts = deps.hosts ?? poolSyncHosts(deps.env)
  } catch (err) {
    deps.say(`[kovo-dispatch] PROOF_GT_CASSETTE_SYNC fail=registry ${(err as Error).message}`)
    return []
  }
  const started = Date.now()
  const out = await syncCassettesToHosts(hosts, set, {
    tools: syncToolsOf(deps.env),
    run: deps.run,
  })
  for (const o of out) deps.say(`[kovo-dispatch] PROOF_GT_CASSETTE_${formatHostSync(o)}`)
  const failed = out.filter(o => o.kind === 'failed').length
  const bundles = files.map(f => basename(f)).join(',')
  deps.say(
    `[kovo-dispatch] PROOF_GT_CASSETTE_SYNC hosts=${out.length} fail=${failed} bundles=${bundles} ` +
      `elapsed_ms=${Date.now() - started}`,
  )
  return out
}

/** CLI body (testable): exit 0 all ok, 1 any host failed, 2 usage / missing or invalid file / registry error. */
async function runCassetteSyncCli(
  argv: readonly string[],
  io: { env: Env; out: (l: string) => void; err: (l: string) => void; run?: SyncRun },
): Promise<number> {
  if (argv.includes('-h') || argv.includes('--help')) {
    io.out('usage: node scripts/lib/pool-cassette-sync.mts [<cassette-file>...]')
    return 0
  }
  const files = argv.length
    ? argv.map(a => resolve(a))
    : proofGtBundleFiles(localCassetteDir(io.env))
  const missing = argv.length ? files.filter(f => !existsSync(f)) : []
  if (files.length === 0 || missing.length) {
    io.err(`pool-cassette-sync: no cassette file at ${missing[0] ?? localCassetteDir(io.env)}`)
    return 2
  }
  let set: BundleSet
  try {
    set = describeBundles(files)
  } catch (err) {
    io.err(`pool-cassette-sync: ${(err as Error).message}`)
    return 2
  }
  let hosts: string[]
  try {
    hosts = poolSyncHosts(io.env)
  } catch (err) {
    io.err(
      `pool-cassette-sync: could not resolve the compute pool registry: ${(err as Error).message}`,
    )
    return 2
  }
  if (hosts.length === 0) {
    io.out('SYNC_SUMMARY ok=0 fail=0 (no LAN workers in the pool registry)')
    return 0
  }
  const out = await syncCassettesToHosts(hosts, set, { tools: syncToolsOf(io.env), run: io.run })
  for (const o of out) {
    io.out(formatHostSync(o))
    if (o.kind === 'failed' && o.stderr) io.err(`  ${o.host}: ${o.stderr}`)
  }
  const fail = out.filter(o => o.kind === 'failed').length
  io.out(`SYNC_SUMMARY ok=${out.length - fail} fail=${fail}`)
  return fail === 0 ? 0 : 1
}

const invokedAs = process.argv[1]
if (
  invokedAs &&
  existsSync(invokedAs) &&
  realpathSync(invokedAs) === fileURLToPath(import.meta.url)
) {
  // No top-level await: importers (kovo-dispatch) stay a synchronous module graph.
  void runCassetteSyncCli(process.argv.slice(2), {
    env: process.env,
    out: l => process.stdout.write(`${l}\n`),
    err: l => process.stderr.write(`${l}\n`),
  }).then(code => {
    process.exitCode = code
  })
}
