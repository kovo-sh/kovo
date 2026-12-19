#!/usr/bin/env node
/**
 * Durable-state sync to Azure Blob Storage (Fleet Split Phase 1, `fleet-p1-blob-sync`).
 *
 *   node scripts/durable-blob-sync.mts [--tier 1|2|all] [--dry-run] [--endpoint <containerUrl>] [--node <name>]
 *                                      [--lease-id <held id>] [--home <dir>] [--state <file>]
 *   node scripts/durable-blob-sync.mts --lease acquire|renew|release [--lease-id <id>] [--endpoint <containerUrl>]
 *   node scripts/durable-blob-sync.mts --pull <blobName> --out <file> [--endpoint <containerUrl>]
 *   node scripts/durable-blob-sync.mts --pull-prefix <prefix/> --out-dir <dir> [--endpoint <containerUrl>]
 *
 * Tier 1 (control plane, advisories, ledgers, `~/runs/durable-archive/`) and Tier 2 (`kovo.sqlite`, `report.json`,
 * `latest-hunt-summary.json` under `~/runs/`, `~/latest-hunt-runs/`, `<state>/latest-hunt/`) upload as
 * `<node>/<path relative to home>` (`<node>/kovo-state/<path>` for the `resolveKovoStateDir` root) BlockBlobs.
 * Strictly append-only: the client has no delete operation, a file that disappears locally is never removed
 * remotely, and a changed file is written as a new blob version (container versioning keeps history). Unchanged
 * files (same size + mtime as the last stored upload, `--state`) are skipped.
 *
 * Single writer: a run that includes Tier 1 holds the 60-second `pino-control-plane.lease` blob lease for the whole
 * upload (renewed as it goes; `--lease-id` renews a lease the caller already holds instead of acquiring one). A lease
 * `409` / `412` exits 3 and writes nothing further — never proceeds. `--lease` exposes acquire / renew / release for
 * scripts/pino-failover.sh.
 *
 * Secrets are structurally refused (`assertNotDeniedSecretPath`) on the lexical AND symlink-resolved path: anything
 * under a `.gemini` dir, `.codex/auth.json`, `*.pat`, `*.env` / `.env.*`, a `guardian-git` or `credentials` dir, and
 * Pino's `pino-secrets.json` / `pino-vault` stores. Refused files are listed in the summary and never read.
 * The ONE `.gemini` exemption is the fail-closed room-history allowlist (scripts/lib/gemini-brain-allowlist.mts):
 * symlink-free `~/.gemini/antigravity-cli/brain/<uuid>/*.md` and `<uuid>/.system_generated/logs/*.jsonl` (Tier 1).
 *
 * Credentials come only from the environment and are never printed: `KOVO_BLOB_CONTAINER_URL` (or `--endpoint`),
 * `KOVO_BLOB_SAS` (write-only, `sp` ⊆ `cw`; push and lease modes), `KOVO_BLOB_READ_SAS` (`sp` ⊆ `rl`; `--pull`,
 * and `sp=rl` for `--pull-prefix`, the Cold-DR restore of every blob under a `/`-terminated prefix into `--out-dir`:
 * scripts/lib/blob-prefix-restore.mts; secret-denied targets are skipped, unsafe names refuse the whole restore).
 * `--dry-run` prints the planned manifest and makes zero HTTP calls (no credentials needed).
 *
 * Exit: 0 done, 1 upload / transport error, 2 usage or credential refusal, 3 lease conflict (another writer).
 */
import { randomUUID } from 'node:crypto'
import {
  createReadStream,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  realpathSync,
  renameSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { homedir, hostname } from 'node:os'
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path'
import { Readable } from 'node:stream'
import { fileURLToPath } from 'node:url'
import { parseArgs } from 'node:util'
import {
  acquireLease,
  type BlobContainer,
  type BlobFailure,
  checkSasPermissions,
  describeFailure,
  getBlob,
  LEASE_DURATION_SECONDS,
  type LeaseId,
  type LeaseResult,
  putBlob,
  releaseLease,
  renewLease,
  type RetryPolicy,
} from './lib/azure-blob-client.mts'
import { restorePrefix } from './lib/blob-prefix-restore.mts'
import { BRAIN_REL, isBrainArtifact, listBrainArtifacts } from './lib/gemini-brain-allowlist.mts'
import { resolveKovoStateDir } from './lib/kovo-state-dir.mts'

export const CONTROL_PLANE_LEASE_BLOB = 'pino-control-plane.lease'
/** Renew the 60s lease once this much time has passed since the last successful acquire / renew. */
const LEASE_RENEW_INTERVAL_MS = 20_000
const DEFAULT_RETRY_BASE_MS = 500
/** Operator wall-clock budget per REST operation (all retries included). */
const DEFAULT_OP_DEADLINE_MS = 120_000
const EXIT_TRANSPORT = 1
const EXIT_USAGE = 2
const EXIT_LEASE_CONFLICT = 3

// ── Structural secret deny-list ───────────────────────────────────────────────────────────────────────────────────

export type DenyRule =
  | 'gemini_dir'
  | 'codex_auth'
  | 'pat_file'
  | 'env_file'
  | 'guardian_git'
  | 'credentials_dir'
  | 'pino_secret_store'

export class DeniedSecretPathError extends Error {
  readonly rule: DenyRule
  readonly path: string
  constructor(rule: DenyRule, path: string) {
    super(`DENIED_SECRET_PATH (${rule}): ${path} is never synced`)
    this.rule = rule
    this.path = path
  }
}

function segmentRule(segments: readonly string[], brainArtifact: boolean): DenyRule | null {
  for (let i = 0; i < segments.length; i += 1) {
    const s = segments[i]!
    if (s === '.gemini' && !brainArtifact) return 'gemini_dir'
    if (s === '.codex' && segments[i + 1] === 'auth.json') return 'codex_auth'
    if (s.endsWith('.pat')) return 'pat_file'
    if (s.endsWith('.env') || s.startsWith('.env.')) return 'env_file'
    if (s === 'guardian-git') return 'guardian_git'
    if (s === 'credentials') return 'credentials_dir'
    if (s === 'pino-secrets.json' || s === 'pino-vault') return 'pino_secret_store'
  }
  return null
}

const isMissing = (err: unknown): boolean => {
  const errno = (err as NodeJS.ErrnoException)?.code
  return errno === 'ENOENT' || errno === 'ENOTDIR'
}

/**
 * Every form a path can take on disk: the lexical absolute path, each symlink hop's target, and the fully resolved
 * path (for a not-yet-existing tail: the resolved nearest existing ancestor + tail). Non-ENOENT errors (ELOOP,
 * EACCES) propagate so the caller fails closed.
 */
function pathForms(abs: string): string[] {
  const forms = [abs]
  const tail: string[] = []
  let cur = abs
  for (;;) {
    try {
      forms.push(join(realpathSync.native(cur), ...tail))
      return forms
    } catch (err) {
      if (!isMissing(err)) throw err
    }
    let link = false
    try {
      link = lstatSync(cur).isSymbolicLink()
    } catch (err) {
      if (!isMissing(err)) throw err
    }
    if (link) {
      cur = resolve(dirname(cur), readlinkSync(cur)) // dangling link: follow its target lexically
      forms.push(join(cur, ...tail))
      continue
    }
    const parent = dirname(cur)
    if (parent === cur) return forms
    tail.unshift(basename(cur))
    cur = parent
  }
}

/**
 * Throws DeniedSecretPathError when `path` (after `~` / `$HOME` expansion, `..` resolution and symlink resolution)
 * is a secret per the structural deny-list; returns the resolved absolute path otherwise.
 */
export function assertNotDeniedSecretPath(path: string, home: string = homedir()): string {
  const expanded = path.replace(/^(?:~|\$HOME|\$\{HOME\})(?=\/|$)/, () => home)
  const abs = resolve(expanded)
  const forms = pathForms(abs)
  const brainArtifact = isBrainArtifact(abs, home)
  for (const form of forms) {
    const rule = segmentRule(form.split(sep).filter(Boolean), brainArtifact)
    if (rule !== null) throw new DeniedSecretPathError(rule, path)
  }
  return forms[forms.length - 1]!
}

// ── Manifest ──────────────────────────────────────────────────────────────────────────────────────────────────────

export type Tier = 1 | 2
export type TierSelection = Tier | 'all'

type RootBase = 'home' | 'state'
type Root = {
  readonly tier: Tier
  readonly base: RootBase
  readonly rel: string
  readonly list: (dir: string) => string[]
  readonly select: (name: string) => boolean
}

const CONTROL_PLANE_FILES = new Set([
  'merge-train-queue.json',
  'coord-backlog.jsonl',
  'main-landing-hooks.json',
  'recall-flywheel-state.json',
  'recall-funnel-latest.json',
  'bug-hunt-ledger.json',
  'post-merge-reviews.jsonl',
  'ground-truth-ledger.json',
  'golden-arch-scorecard.json',
  'worker-registry.json',
  'compute-pool.json',
  'plans.json',
  'priorities.md',
])
const isPinoState = (name: string): boolean =>
  name.startsWith('pino-') && (name.endsWith('.json') || name.endsWith('.jsonl'))
const TIER2_FILES = new Set(['kovo.sqlite', 'report.json', 'latest-hunt-summary.json'])
const any = (): boolean => true

const t1 = (base: RootBase, rel: string): Root => ({
  tier: 1,
  base,
  rel,
  list: dir => listFiles(dir, true),
  select: any,
})
const t2 = (base: RootBase, rel: string): Root => ({
  tier: 2,
  base,
  rel,
  list: dir => listFiles(dir, true),
  select: n => TIER2_FILES.has(n),
})
const ROOTS: readonly Root[] = [
  // The state root's own selection is shallow: it also holds ~10 GB of rotatable worker / merge logs.
  {
    tier: 1,
    base: 'state',
    rel: '',
    list: dir => listFiles(dir, false),
    select: n => CONTROL_PLANE_FILES.has(n) || isPinoState(n),
  },
  t1('state', 'advisory-drafts'),
  t1('state', 'cve-drafts'),
  t1('state', 'people-chat'),
  t1('state', 'pino-uploads'),
  t1('state', 'push'),
  t1('home', 'runs/durable-archive'),
  t1('home', 'runs/diagnostic-reports'),
  { tier: 1, base: 'home', rel: BRAIN_REL.join('/'), list: listBrainArtifacts, select: any },
  t2('home', 'runs'),
  t2('home', 'latest-hunt-runs'),
  t2('state', 'latest-hunt'),
]
/** Blob-name prefix of the state root (`KOVO_STATE_DIR`, default the per-user kovo config dir). */
const STATE_BLOB_PREFIX = 'kovo-state'

export type ManifestEntry =
  | {
      readonly kind: 'upload'
      readonly tier: Tier
      readonly absPath: string
      readonly blobName: string
      readonly bytes: number
      readonly mtimeMs: number
    }
  | {
      readonly kind: 'refused'
      readonly tier: Tier
      readonly path: string
      readonly rule: DenyRule
    }

function listFiles(dir: string, recurse: boolean): string[] {
  let entries
  try {
    entries = readdirSync(dir, { withFileTypes: true })
  } catch (err) {
    if (isMissing(err)) return []
    throw err
  }
  const out: string[] = []
  for (const e of entries.sort((a, b) => a.name.localeCompare(b.name))) {
    const full = join(dir, e.name)
    if (e.isDirectory()) {
      if (recurse) out.push(...listFiles(full, true))
    } else if (e.isFile() || e.isSymbolicLink()) out.push(full)
  }
  return out
}

/**
 * The deterministic upload plan for `tier` (refused secret paths are listed, never read). Blob names are
 * `<node>/<home-relative path>` and `<node>/kovo-state/<state-root-relative path>`.
 */
export function planManifest(
  home: string,
  stateDir: string,
  node: string,
  tier: TierSelection,
): ManifestEntry[] {
  const seen = new Set<string>()
  const out: ManifestEntry[] = []
  for (const root of ROOTS) {
    if (tier !== 'all' && root.tier !== tier) continue
    const baseDir = root.base === 'home' ? home : stateDir
    for (const file of root.list(join(baseDir, root.rel))) {
      if (!root.select(basename(file))) continue
      const inBase = relative(baseDir, file).split(sep).join('/')
      const relPath = root.base === 'home' ? inBase : `${STATE_BLOB_PREFIX}/${inBase}`
      const blobName = `${node}/${relPath}`
      if (seen.has(blobName)) continue
      seen.add(blobName)
      let real: string
      try {
        real = assertNotDeniedSecretPath(file, home)
      } catch (err) {
        if (!(err instanceof DeniedSecretPathError)) throw err
        out.push({ kind: 'refused', tier: root.tier, path: relPath, rule: err.rule })
        continue
      }
      const st = statSync(real)
      if (!st.isFile()) continue
      out.push({
        kind: 'upload',
        tier: root.tier,
        absPath: real,
        blobName,
        bytes: st.size,
        mtimeMs: st.mtimeMs,
      })
    }
  }
  return out
}

// ── Upload under the single-writer lease ──────────────────────────────────────────────────────────────────────────

type UploadOutcome =
  | { readonly kind: 'stored'; readonly blobName: string; readonly bytes: number }
  | { readonly kind: 'unchanged'; readonly blobName: string }
  | { readonly kind: 'error'; readonly blobName: string; readonly detail: string }

type LeaseHold =
  | { readonly kind: 'none' }
  | { readonly kind: 'held'; readonly leaseId: LeaseId; readonly owned: boolean; renewedAt: number }

export type SyncSummary =
  | {
      readonly kind: 'synced'
      readonly uploads: readonly UploadOutcome[]
      readonly refused: readonly ManifestEntry[]
    }
  | {
      readonly kind: 'lease_conflict'
      readonly status: 409 | 412
      readonly errorCode: string
      readonly uploads: readonly UploadOutcome[]
    }
  | {
      readonly kind: 'lease_error'
      readonly detail: string
      readonly uploads: readonly UploadOutcome[]
    }

type SyncState = Record<string, string>
const fingerprint = (e: { bytes: number; mtimeMs: number }): string => `${e.bytes}:${e.mtimeMs}`

function readState(file: string): SyncState {
  let raw: string
  try {
    raw = readFileSync(file, 'utf8')
  } catch (err) {
    if (isMissing(err)) return {}
    throw err
  }
  return JSON.parse(raw) as SyncState
}

function writeAtomic(file: string, data: string | Uint8Array): void {
  mkdirSync(dirname(file), { recursive: true, mode: 0o700 })
  const tmp = `${file}.${process.pid}.tmp`
  writeFileSync(tmp, data, { mode: 0o600 })
  renameSync(tmp, file)
}

async function takeLease(
  container: BlobContainer,
  heldLeaseId: LeaseId | null,
): Promise<LeaseResult & { owned: boolean }> {
  if (heldLeaseId !== null)
    return { ...(await renewLease(container, CONTROL_PLANE_LEASE_BLOB, heldLeaseId)), owned: false }
  // The lease blob must exist before it can be leased; create-only so an existing (possibly leased) blob is untouched.
  const created = await putBlob(
    container,
    CONTROL_PLANE_LEASE_BLOB,
    { kind: 'bytes', bytes: new Uint8Array() },
    true,
  )
  if (created.kind === 'error') return { ...created, owned: true }
  return {
    ...(await acquireLease(container, CONTROL_PLANE_LEASE_BLOB, randomUUID() as LeaseId)),
    owned: true,
  }
}

async function uploadOne(
  container: BlobContainer,
  entry: Extract<ManifestEntry, { kind: 'upload' }>,
): Promise<UploadOutcome> {
  const body = {
    kind: 'stream' as const,
    bytes: entry.bytes,
    open: () => Readable.toWeb(createReadStream(entry.absPath)) as ReadableStream<Uint8Array>,
  }
  const put = await putBlob(container, entry.blobName, body, false)
  switch (put.kind) {
    case 'stored':
      return { kind: 'stored', blobName: entry.blobName, bytes: entry.bytes }
    case 'conflict':
      return {
        kind: 'error',
        blobName: entry.blobName,
        detail: `HTTP ${put.status} ${put.errorCode}`,
      }
    case 'error':
      return { kind: 'error', blobName: entry.blobName, detail: describeFailure(put.failure) }
    default:
      return assertNever(put)
  }
}

/** Upload `manifest`; a Tier-1 entry makes the run hold the control-plane lease (fail closed on 409 / 412). */
export async function syncManifest(
  container: BlobContainer,
  manifest: readonly ManifestEntry[],
  stateFile: string,
  heldLeaseId: LeaseId | null,
): Promise<SyncSummary> {
  const uploads: UploadOutcome[] = []
  let hold: LeaseHold = { kind: 'none' }
  if (manifest.some(e => e.tier === 1)) {
    const lease = await takeLease(container, heldLeaseId)
    if (lease.kind === 'conflict')
      return { kind: 'lease_conflict', status: lease.status, errorCode: lease.errorCode, uploads }
    if (lease.kind === 'error')
      return { kind: 'lease_error', detail: describeFailure(lease.failure), uploads }
    hold = { kind: 'held', leaseId: lease.leaseId, owned: lease.owned, renewedAt: Date.now() }
  }
  try {
    // Inside the try: a corrupt state file throws, and the finally must still release an owned lease.
    const state = readState(stateFile)
    for (const entry of manifest) {
      if (entry.kind !== 'upload') continue
      if (state[entry.blobName] === fingerprint(entry)) {
        uploads.push({ kind: 'unchanged', blobName: entry.blobName })
        continue
      }
      if (hold.kind === 'held' && Date.now() - hold.renewedAt >= LEASE_RENEW_INTERVAL_MS) {
        const renewed = await renewLease(container, CONTROL_PLANE_LEASE_BLOB, hold.leaseId)
        if (renewed.kind === 'conflict')
          return {
            kind: 'lease_conflict',
            status: renewed.status,
            errorCode: renewed.errorCode,
            uploads,
          }
        if (renewed.kind === 'error')
          return { kind: 'lease_error', detail: describeFailure(renewed.failure), uploads }
        hold.renewedAt = Date.now()
      }
      const outcome = await uploadOne(container, entry)
      uploads.push(outcome)
      if (outcome.kind === 'stored') {
        state[entry.blobName] = fingerprint(entry)
        writeAtomic(stateFile, `${JSON.stringify(state, null, 1)}\n`)
      }
    }
  } finally {
    if (hold.kind === 'held' && hold.owned) {
      const released = await releaseLease(container, CONTROL_PLANE_LEASE_BLOB, hold.leaseId)
      if (released.kind !== 'released') {
        const why =
          released.kind === 'error'
            ? describeFailure(released.failure)
            : `HTTP ${released.status} ${released.errorCode}`
        process.stderr.write(
          `durable-blob-sync: lease release refused (${why}); it expires in 60s\n`,
        )
      }
    }
  }
  return { kind: 'synced', uploads, refused: manifest.filter(e => e.kind === 'refused') }
}

// ── CLI ───────────────────────────────────────────────────────────────────────────────────────────────────────────

type Mode =
  | { readonly kind: 'push'; readonly tier: TierSelection; readonly dryRun: boolean }
  | { readonly kind: 'lease'; readonly action: 'acquire' | 'renew' | 'release' }
  | { readonly kind: 'pull'; readonly blobName: string; readonly out: string }
  | { readonly kind: 'pull_prefix'; readonly prefix: string; readonly outDir: string }

class UsageError extends Error {}

function parseTier(raw: string): TierSelection {
  if (raw === 'all') return 'all'
  if (raw === '1') return 1
  if (raw === '2') return 2
  throw new UsageError(`--tier must be 1, 2 or all (got ${raw})`)
}

function parseMode(v: Record<string, string | boolean | undefined>): Mode {
  const lease = v['lease']
  const pull = v['pull']
  if (typeof lease === 'string') {
    if (lease === 'acquire' || lease === 'renew' || lease === 'release')
      return { kind: 'lease', action: lease }
    throw new UsageError(`--lease must be acquire, renew or release (got ${lease})`)
  }
  const pullPrefix = v['pull-prefix']
  if (typeof pullPrefix === 'string') {
    const outDir = v['out-dir']
    if (typeof outDir !== 'string' || !outDir)
      throw new UsageError('--pull-prefix needs --out-dir <dir>')
    if (!pullPrefix.endsWith('/') || pullPrefix.startsWith('/'))
      throw new UsageError('--pull-prefix must be a relative blob prefix ending in "/"')
    return { kind: 'pull_prefix', prefix: pullPrefix, outDir }
  }
  if (typeof pull === 'string') {
    const out = v['out']
    if (typeof out !== 'string') throw new UsageError('--pull needs --out <file>')
    return { kind: 'pull', blobName: pull, out }
  }
  return {
    kind: 'push',
    tier: parseTier(typeof v['tier'] === 'string' ? v['tier'] : 'all'),
    dryRun: v['dry-run'] === true,
  }
}

function positiveMs(raw: string | boolean | undefined, fallback: number, flag: string): number {
  if (typeof raw !== 'string') return fallback
  const n = Number(raw)
  if (!Number.isFinite(n) || n < 0)
    throw new UsageError(`${flag} must be a non-negative number of ms`)
  return n
}

function containerFrom(
  v: Record<string, string | boolean | undefined>,
  sasEnv: string,
  allowed: string,
  required: string,
): BlobContainer {
  const endpoint =
    typeof v['endpoint'] === 'string' ? v['endpoint'] : process.env['KOVO_BLOB_CONTAINER_URL']
  if (!endpoint)
    throw new UsageError('no container URL: pass --endpoint or set KOVO_BLOB_CONTAINER_URL')
  let url: URL
  try {
    url = new URL(endpoint)
  } catch {
    throw new UsageError('container URL is not a valid URL')
  }
  if (url.search)
    throw new UsageError(
      'container URL must not carry a query (the SAS comes from the environment)',
    )
  const sas = checkSasPermissions(process.env[sasEnv] ?? '', allowed, required)
  if (sas.kind === 'rejected') throw new UsageError(`${sasEnv} refused: ${sas.reason}`)
  const retry: RetryPolicy = {
    baseDelayMs: positiveMs(v['retry-base-ms'], DEFAULT_RETRY_BASE_MS, '--retry-base-ms'),
    deadlineMs: positiveMs(v['deadline-ms'], DEFAULT_OP_DEADLINE_MS, '--deadline-ms'),
  }
  return { url, sas: sas.sas, retry }
}

const print = (obj: unknown): void => {
  process.stdout.write(`${JSON.stringify(obj)}\n`)
}

function leaseIdFlag(v: Record<string, string | boolean | undefined>): LeaseId | null {
  const raw = v['lease-id']
  return typeof raw === 'string' && raw ? (raw as LeaseId) : null
}

async function runLease(
  v: Record<string, string | boolean | undefined>,
  action: 'acquire' | 'renew' | 'release',
): Promise<number> {
  const container = containerFrom(v, 'KOVO_BLOB_SAS', 'cw', 'w')
  const held = leaseIdFlag(v)
  if (action !== 'acquire' && held === null)
    throw new UsageError(`--lease ${action} needs --lease-id`)
  const result =
    action === 'release' && held !== null
      ? await releaseLease(container, CONTROL_PLANE_LEASE_BLOB, held)
      : await takeLease(container, action === 'renew' ? held : null)
  switch (result.kind) {
    case 'acquired':
      print({ lease: 'acquired', leaseId: result.leaseId, durationSeconds: LEASE_DURATION_SECONDS })
      return 0
    case 'released':
      print({ lease: 'released' })
      return 0
    case 'conflict':
      print({ lease: 'conflict', status: result.status, errorCode: result.errorCode })
      return EXIT_LEASE_CONFLICT
    case 'error':
      print({ lease: 'error', detail: describeFailure(result.failure) })
      return EXIT_TRANSPORT
    default:
      return assertNever(result)
  }
}

async function runPull(
  v: Record<string, string | boolean | undefined>,
  blobName: string,
  out: string,
  home: string,
): Promise<number> {
  const target = assertNotDeniedSecretPath(out, home)
  const container = containerFrom(v, 'KOVO_BLOB_READ_SAS', 'rl', 'r')
  const got = await getBlob(container, blobName)
  switch (got.kind) {
    case 'found':
      writeAtomic(target, got.body)
      print({ pull: 'found', blob: blobName, bytes: got.body.byteLength, out: target })
      return 0
    case 'not_found':
      print({ pull: 'not_found', blob: blobName })
      return EXIT_TRANSPORT
    case 'error':
      print({ pull: 'error', blob: blobName, detail: describeFailure(got.failure) })
      return EXIT_TRANSPORT
    default:
      return assertNever(got)
  }
}

async function runPullPrefix(
  v: Record<string, string | boolean | undefined>,
  prefix: string,
  outDir: string,
  home: string,
): Promise<number> {
  const out = assertNotDeniedSecretPath(outDir, home)
  const container = containerFrom(v, 'KOVO_BLOB_READ_SAS', 'rl', 'rl')
  const deny = (target: string): DenyRule | null => {
    try {
      assertNotDeniedSecretPath(target, home)
      return null
    } catch (err) {
      if (err instanceof DeniedSecretPathError) return err.rule
      throw err
    }
  }
  const summary = await restorePrefix(container, prefix, out, deny)
  const base = { mode: 'pull-prefix', prefix, outDir: out }
  switch (summary.kind) {
    case 'restored': {
      const { pulled, denied, errors, pages } = summary
      const result = errors.length > 0 ? 'partial' : 'restored'
      print({
        ...base,
        result,
        pulled: pulled.length,
        denied: denied.length,
        pages,
        errors,
        deniedBlobs: denied,
      })
      return errors.length > 0 ? EXIT_TRANSPORT : 0
    }
    case 'empty':
      print({ ...base, result: 'empty', pulled: 0, denied: 0, pages: summary.pages })
      return EXIT_TRANSPORT
    case 'unsafe':
      print({ ...base, result: 'unsafe', pulled: 0, unsafe: summary.unsafe })
      return EXIT_USAGE
    case 'list_error':
      print({ ...base, result: 'list_error', pulled: 0, detail: summary.detail })
      return EXIT_TRANSPORT
    default:
      return assertNever(summary)
  }
}

async function runPush(
  v: Record<string, string | boolean | undefined>,
  tier: TierSelection,
  dryRun: boolean,
  home: string,
): Promise<number> {
  const node = typeof v['node'] === 'string' ? v['node'] : hostname()
  if (!node || node.includes('/'))
    throw new UsageError('--node must be a non-empty name without "/"')
  const manifest = planManifest(
    home,
    resolveKovoStateDir({ ...process.env, HOME: home }),
    node,
    tier,
  )
  if (dryRun) {
    print({
      mode: 'dry-run',
      node,
      tier,
      uploads: manifest
        .filter(e => e.kind === 'upload')
        .map(e => ({ tier: e.tier, blob: e.blobName, bytes: e.bytes })),
      refused: manifest.filter(e => e.kind === 'refused'),
    })
    return 0
  }
  const container = containerFrom(v, 'KOVO_BLOB_SAS', 'cw', 'w')
  const stateFile =
    typeof v['state'] === 'string'
      ? resolve(v['state'])
      : join(home, '.cache/kovo/durable-blob-sync', `${node}.json`)
  const summary = await syncManifest(container, manifest, stateFile, leaseIdFlag(v))
  const count = (k: UploadOutcome['kind']): number =>
    summary.uploads.filter(u => u.kind === k).length
  const errors = summary.uploads.filter(u => u.kind === 'error')
  const base = {
    mode: 'push',
    node,
    tier,
    stored: count('stored'),
    unchanged: count('unchanged'),
    errors,
  }
  switch (summary.kind) {
    case 'synced':
      print({ ...base, result: 'synced', refused: summary.refused })
      return errors.length > 0 ? EXIT_TRANSPORT : 0
    case 'lease_conflict':
      print({
        ...base,
        result: 'lease_conflict',
        status: summary.status,
        errorCode: summary.errorCode,
      })
      return EXIT_LEASE_CONFLICT
    case 'lease_error':
      print({ ...base, result: 'lease_error', detail: summary.detail })
      return EXIT_TRANSPORT
    default:
      return assertNever(summary)
  }
}

export async function main(argv: readonly string[]): Promise<number> {
  try {
    const { values: v } = parseArgs({
      args: [...argv],
      options: {
        tier: { type: 'string' },
        'dry-run': { type: 'boolean' },
        endpoint: { type: 'string' },
        node: { type: 'string' },
        home: { type: 'string' },
        state: { type: 'string' },
        lease: { type: 'string' },
        'lease-id': { type: 'string' },
        pull: { type: 'string' },
        out: { type: 'string' },
        'pull-prefix': { type: 'string' },
        'out-dir': { type: 'string' },
        'retry-base-ms': { type: 'string' },
        'deadline-ms': { type: 'string' },
      },
      strict: true,
    })
    const home = typeof v.home === 'string' ? resolve(v.home) : homedir()
    if (!isAbsolute(home)) throw new UsageError('--home must resolve to an absolute path')
    const mode = parseMode(v)
    switch (mode.kind) {
      case 'push':
        return await runPush(v, mode.tier, mode.dryRun, home)
      case 'lease':
        return await runLease(v, mode.action)
      case 'pull':
        return await runPull(v, mode.blobName, mode.out, home)
      case 'pull_prefix':
        return await runPullPrefix(v, mode.prefix, mode.outDir, home)
      default:
        return assertNever(mode)
    }
  } catch (err) {
    const argvError = String((err as NodeJS.ErrnoException)?.code ?? '').startsWith(
      'ERR_PARSE_ARGS',
    )
    if (err instanceof UsageError || err instanceof DeniedSecretPathError || argvError) {
      process.stderr.write(`durable-blob-sync: ${(err as Error).message}\n`)
      return EXIT_USAGE
    }
    throw err
  }
}

function assertNever(x: never): never {
  throw new Error(`durable-blob-sync: unhandled variant ${JSON.stringify(x)}`)
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = await main(process.argv.slice(2))
}
