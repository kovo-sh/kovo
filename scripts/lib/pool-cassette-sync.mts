/**
 * Proof-GT cassette sync to every LAN pool worker (PROOF-GT-10X-RESET a): the coordinator's recorded bundles
 * (`latest.jsonl.gz`, `rep12-latest.jsonl.gz`, every `micro*-*.jsonl.gz`) under `~/.cache/kovo/proof-gt-cassettes/`
 * land in the same dir on each non-`local` pool node, so a worker replays them with `scripts/proof-gt-replay.mts`
 * (the remote prelude exports `KOVO_PROOF_GT_CASSETTES_DIR`) and the prove-flip gate finds them.
 *
 * Skip: a sha256 signature over each bundle's name + size + mtime is written to a per-host sentinel after a clean
 * rsync. One `ssh` probe reads it back (and checks each bundle file still exists); a match skips the host with no
 * rsync, so an unchanged bundle set costs one round trip per host, in parallel.
 *
 * CLI (`scripts/sync-proof-gt-cassettes.sh` execs it): `node scripts/lib/pool-cassette-sync.mts [<file>...]`
 * (default: the bundle set above). One `SYNC_OK <host>[ (unchanged)]` / `SYNC_FAIL <host> step=<s> exit=<n>` line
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
import { createHash } from 'node:crypto'
import { existsSync, readdirSync, readFileSync, realpathSync, statSync } from 'node:fs'
import { homedir } from 'node:os'
import { basename, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { PROOF_GT_CASSETTES_REL } from './kovo-paths.mts'
import { loadPoolConfig } from './pool-registry.mts'

type Env = Readonly<Record<string, string | undefined>>
/** The per-host sentinel holding the last cleanly synced bundle-set signature. */
const CASSETTE_SYNC_SENTINEL = '.kovo-cassette-sync'
const SIGNATURE_RE = /^[0-9a-f]{64}$/
const SYNC_BUFFER = 4 << 20
/** Wall-clock kill for one ssh probe / sentinel write. */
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

/** sha256 over each file's basename, size and mtime: the bundle-set identity the sentinel stores. */
function cassetteSignature(files: readonly string[]): string {
  const h = createHash('sha256')
  for (const f of files) {
    const st = statSync(f)
    h.update(`${basename(f)}\0${st.size}\0${Math.trunc(st.mtimeMs)}\n`)
  }
  return h.digest('hex')
}

type SyncStep = 'probe' | 'rsync' | 'sentinel'
export type HostSyncOutcome =
  | { readonly kind: 'unchanged'; readonly host: string }
  | { readonly kind: 'synced'; readonly host: string }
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

/** The bounded ssh argv every probe / rsync transport / sentinel write uses. */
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

const shSingleQuote = (s: string): string => `'${s.replaceAll("'", `'\\''`)}'`

/** One host: probe the sentinel; on a mismatch rsync every bundle, then record the signature. */
async function syncHost(
  host: string,
  files: readonly string[],
  signature: string,
  tools: SyncTools,
  run: SyncRun,
): Promise<HostSyncOutcome> {
  if (!SIGNATURE_RE.test(signature)) throw new Error(`cassette sync: bad signature ${signature}`)
  const ssh = sshArgv(tools)
  const names = files.map(f => shSingleQuote(basename(f))).join(' ')
  const dir = `~/${PROOF_GT_CASSETTES_REL}`
  const fail = (step: SyncStep, r: RunResult): HostSyncOutcome => ({
    kind: 'failed',
    host,
    step,
    exit: r.exit,
    stderr: r.stderr.trim(),
  })
  // A missing bundle file prints no signature, so the host re-syncs.
  const probe = `mkdir -p ${dir} && cd ${dir} && for f in ${names}; do [ -f "$f" ] || exit 0; done; cat ${CASSETTE_SYNC_SENTINEL} 2>/dev/null; exit 0`
  const seen = await run(ssh[0]!, [...ssh.slice(1), host, probe], SSH_CALL_TIMEOUT_MS)
  if (seen.exit !== '0') return fail('probe', seen)
  if (seen.stdout.trim() === signature) return { kind: 'unchanged', host }
  const copied = await run(
    tools.rsync,
    [
      '-az',
      `--timeout=${RSYNC_IO_TIMEOUT_SEC}`,
      '-e',
      ssh.join(' '),
      ...files,
      `${host}:${PROOF_GT_CASSETTES_REL}/`,
    ],
    RSYNC_WALL_TIMEOUT_MS,
  )
  if (copied.exit !== '0') return fail('rsync', copied)
  const mark = `printf '%s\\n' ${signature} > ${dir}/${CASSETTE_SYNC_SENTINEL}`
  const marked = await run(ssh[0]!, [...ssh.slice(1), host, mark], SSH_CALL_TIMEOUT_MS)
  return marked.exit === '0' ? { kind: 'synced', host } : fail('sentinel', marked)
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

/** Sync `files` to every host in parallel; one outcome per host, in host order. */
function syncCassettesToHosts(
  hosts: readonly string[],
  files: readonly string[],
  deps: { tools: SyncTools; run?: SyncRun },
): Promise<HostSyncOutcome[]> {
  const signature = cassetteSignature(files)
  const run = deps.run ?? defaultSyncRun
  return Promise.all(hosts.map(h => syncHost(h, files, signature, deps.tools, run)))
}

function formatHostSync(o: HostSyncOutcome): string {
  switch (o.kind) {
    case 'synced':
      return `SYNC_OK ${o.host}`
    case 'unchanged':
      return `SYNC_OK ${o.host} (unchanged)`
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
  let hosts: readonly string[]
  try {
    hosts = deps.hosts ?? poolSyncHosts(deps.env)
  } catch (err) {
    deps.say(`[kovo-dispatch] PROOF_GT_CASSETTE_SYNC fail=registry ${(err as Error).message}`)
    return []
  }
  const started = Date.now()
  const out = await syncCassettesToHosts(hosts, files, {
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

/** CLI body (testable): exit 0 all ok, 1 any host failed, 2 usage / missing file / registry error. */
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
  const out = await syncCassettesToHosts(hosts, files, { tools: syncToolsOf(io.env), run: io.run })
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
