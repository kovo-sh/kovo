/**
 * Tree-SHA-bound PRE_ENQUEUE_CHECK attestation reused by the merge train (DECISION SPEEDUP-ROUND-2: c).
 *
 * Producer (`pre-enqueue-check.mts`): every clean pass of `branch` merged with main records a coverage-typed
 * `TreeVerificationReceipt` `{ mergedTreeSha, baseTreeSha, gateFingerprint, toolchain, passedAt, branch, headSha,
 * coverage }` in `<state dir>/pre-enqueue-tree-cache.jsonl` (same root as merge-train-queue.json; atomic rewrite;
 * TTL-only eviction: past `ATTESTATION_FILE_HIGH_WATER` rows the expired ones go, a live row never does,
 * pre-enqueue-receipt-retention.mts) and logs `PRE_ENQUEUE_RECEIPT[_SKIPPED]`. `coverage.checks` names the exact checks verified
 * on that tree (`tsc`, `static`); a `suites` coverage adds its lane and `ran`, the exact fast-test list the runner
 * passed. A `static-only` receipt carries no suite: it never projects to a `TreeAttestation`, so it can never cut a
 * fast suite (the merge gate's miss line names its checks: `reason=static_only_receipt:tsc+static`).
 *
 * `toolchain` is the gate host's `gateToolchain` (gate-tree-cache.mts): installed-deps digest, TypeScript version, Node
 * version and UTC date bucket of the checkout whose dependency trees the gate worktree links, so a host `npm ci`, a
 * compiler / runtime bump or a day boundary (a `tests/QUARANTINE.json` expiry) never reuses an older pass.
 *
 * Consumer (`merge-batch.mjs` default gate, after a `refs/notes/gate-cache` miss): a gate whose tip tree, base
 * tree, gate fingerprint and toolchain equal a fresh attestation (passedAt within `ATTESTATION_WINDOW_MS`) asks the tip's own
 * `worker-gate.sh --print-plan` (merge-gate env) for the lane + fast tests the merge gate requires. Lanes are ordered
 * `scoped` < `full`; a narrower attested lane misses. A hit still runs the REAL gate: every static check, tsc,
 * unwired, strict scope and prod-deps. Only its fast-test selection drops to the residual (the required tests the
 * attestation did not run, e.g. build-artifact consumers pre-enqueue defers): `files`, which merge-batch stages as a
 * list file for the gate's own `--shard 1/1 --shard-files-from <list>` (merge-batch-shard-files.mts; any length, never
 * argv). When nothing is left, one attested suite re-runs as a canary because the gate needs a non-empty list.
 *
 * Delta reuse (TRAIN-SPEED: a): when no attestation matches the train's tree exactly (main moved, or a coalesced
 * batch), `pre-enqueue-multi-delta.mts` plans every fresh receipt of a branch head the tip merges on its own delta and
 * credits a suite some receipt ran and its own delta cannot reach; the gate runs the rest (`GATE_TREE_CACHE_DELTA`).
 *
 * Writers serialize on `<file>.lock` (file-lock.mts `withFileLockSync`): concurrent pre-enqueue passes never drop
 * each other's receipts. The gate fingerprint is tree-bound only (`TREE_FILES` blob ids: the gate, runner and selection
 * code IN the attested tree). The consumer selects with the tip's own copies (`planInTip`, the delta's graph
 * selection, which turns FULL on any of them), so the host checkout's copies never invalidate a receipt. A receipt
 * format or matching change bumps `TREE_ATTESTATION_VERSION` instead.
 *
 * Every other case runs the unchanged full gate: another fingerprint, another toolchain, expired or missing, a plan
 * error, or an unsafe test path. `KOVO_GATE_CACHE_BYPASS=1` bypasses it too.
 */
import { execFile, spawnSync } from 'node:child_process'
import { createHash, randomUUID } from 'node:crypto'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { promisify } from 'node:util'
import { withFileLockSync } from './file-lock.mts'
import { gateToolchain, type GateToolchain } from './gate-tree-cache.mts'
import { resolveMergeTrainQueueDir } from './kovo-state-dir.mts'
import { resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { linkWorktreeDeps, WORKTREE_DEP_LINKS } from './link-worktree-deps.mts'
import { SHARD_FILE_RE } from './merge-batch-shard-files.mts'
import { assertNever } from './merge-infra-verdict.mts'
import { retainReceiptRows } from './pre-enqueue-receipt-retention.mts'

export const TREE_ATTESTATION_VERSION = 'pre-enqueue-tree-v4'
export const TREE_ATTESTATION_FILE = 'pre-enqueue-tree-cache.jsonl'
/** Freshness window of one attestation (DECISION SPEEDUP-ROUND-2: c, raised 30m -> 60m by the GATE_TREE_CACHE fix). */
export const ATTESTATION_WINDOW_MS = 60 * 60_000
/**
 * Disk-sanity high-water mark of the rewritten jsonl (each entry carries its test list): past it the expired rows are
 * evicted; a row inside ATTESTATION_WINDOW_MS never is. Not a work/recall budget.
 */
// kovo-cap: physical:PRE_ENQUEUE_TREE_CACHE_FILE_ENTRIES
const ATTESTATION_FILE_HIGH_WATER = 512
const PLAN_TIMEOUT_MS = 120_000
/** Receipt-file writer lock (a few ms of read + rewrite under it); a dead / stuck holder is reclaimed. */
const RECEIPT_LOCK = Object.freeze({
  staleMs: 30_000,
  timeoutMs: 10_000,
  retryMs: 5,
  label: 'pre-enqueue-tree-cache',
  busyCode: 'ETREERECEIPTLOCKBUSY',
})
const BYPASS_ENV = 'KOVO_GATE_CACHE_BYPASS'
/**
 * Gate, runner and test-selection code read from the merged tree (blob ids): the gate fingerprint. Only selection
 * semantics: a merge-train helper edit (recorder, matcher, toolchain probe) or a host checkout sync never wipes the
 * waiting receipts.
 */
const TREE_FILES = [
  'scripts/worker-gate.sh',
  'scripts/lib/preflight-test-select.ts',
  'scripts/lib/test-impact.ts',
  'scripts/lib/gate-graph-select.mts',
  'scripts/run-fast-tests.sh',
  'scripts/test-tiers.ts',
  'scripts/lib/gate-lane-plan.mts',
  'scripts/lib/test-impact-routes.mts',
] as const
const TOOLCHAIN_FIELDS = [
  'deps',
  'ts',
  'node',
  'day',
] as const satisfies readonly (keyof GateToolchain)[]
const runFile = promisify(execFile)

export type GateLane = 'scoped' | 'full'
/** A check one clean pre-enqueue pass verified on its merged tree (`static`: registry minus its pre-enqueue skips). */
export type VerifiedCheck = 'tsc' | 'static'
const VERIFIED_CHECKS: readonly VerifiedCheck[] = ['tsc', 'static']
/** What one receipt verified: checks only (`static-only`), or checks plus the fast suites of one lane (`suites`). */
export type TreeCoverage =
  | { kind: 'static-only'; checks: VerifiedCheck[] }
  | { kind: 'suites'; checks: VerifiedCheck[]; lane: GateLane; ran: string[] }
type Env = Record<string, string | undefined>
/** Injected git: `{ ok, out }` (stdout trimmed); never throws on a non-zero exit. */
export type TreeGit = (cwd: string, args: string[]) => { ok: boolean; out: string }

export interface TreeAttestation {
  v: typeof TREE_ATTESTATION_VERSION
  mergedTreeSha: string
  baseTreeSha: string
  gateFingerprint: string
  toolchain: GateToolchain
  lane: GateLane
  passedAt: number
  branch: string
  headSha: string
  mergedSha: string
  ran: string[]
  checks: VerifiedCheck[]
}
/** One `pre-enqueue-tree-cache.jsonl` row: a clean pass's tree key + exactly what it verified there. */
export type TreeVerificationReceipt = Omit<TreeAttestation, 'lane' | 'ran' | 'checks'> & {
  coverage: TreeCoverage
}
/** The merge gate's required fast lane on the tip (`lane: null`: docs/skip lane, nothing to reuse). */
export type RequiredGateTests =
  | { ok: true; lane: GateLane | null; tests: string[]; reason: string }
  | { ok: false; reason: string }
export type AttestedGate =
  | {
      hit: true
      /** The fast tests the reduced gate runs (`--shard-files-from`): the residual, or the one canary. */
      files: string[]
      entry: TreeAttestation
      requiredLane: GateLane
      residual: string[]
      skipped: number
      canary: string | null
      line: string
    }
  | { hit: false; reason: string; line: string }

const sha256 = (s: string): string => createHash('sha256').update(s).digest('hex')
export const LANE_RANK: Record<GateLane, number> = { scoped: 0, full: 1 }
const isLane = (v: unknown): v is GateLane => v === 'scoped' || v === 'full'
export const short = (sha: string): string => sha.slice(0, 12)

/** `<state dir>/pre-enqueue-tree-cache.jsonl`, the merge-train-queue.json root (`queueStateDir`). */
export function treeAttestationPath(env: Env = process.env): string {
  return join(resolveMergeTrainQueueDir(env), TREE_ATTESTATION_FILE)
}

/** The lane a pre-enqueue `selection` ran (`scoped: …` / `full: …`); null for pin-only / docs / skips. */
export function attestedLane(selection: string): GateLane | null {
  const mode = /^(scoped|full):/.exec(selection)?.[1]
  return isLane(mode) ? mode : null
}

function treeOf(git: TreeGit, repo: string, sha: string): string | null {
  const r = git(repo, ['rev-parse', '--verify', '--quiet', `${sha}^{tree}`])
  return r.ok && r.out ? r.out : null
}

/**
 * Version + the merged tree's blob id of every gate / runner / selection script (`TREE_FILES`): a pure function of
 * the tree, never of this host's checkout. Null when the tree has no `scripts/worker-gate.sh` (no merge gate).
 */
export function treeGateFingerprint(git: TreeGit, repo: string, sha: string): string | null {
  const blobs = TREE_FILES.map(p => {
    const r = git(repo, ['rev-parse', '--verify', '--quiet', `${sha}:${p}`])
    return { p, blob: r.ok && r.out ? r.out : 'absent' }
  })
  if (blobs[0]!.blob === 'absent') return null
  return sha256([TREE_ATTESTATION_VERSION, ...blobs.map(b => `${b.p}=${b.blob}`)].join('\n'))
}

function parseToolchain(v: unknown): GateToolchain | null {
  if (!v || typeof v !== 'object') return null
  const o = v as Record<string, unknown>
  const [deps, ts, node, day] = TOOLCHAIN_FIELDS.map(k => o[k])
  if (typeof deps !== 'string' || typeof ts !== 'string') return null
  if (typeof node !== 'string' || typeof day !== 'string') return null
  return { deps, ts, node, day }
}

/** The first toolchain field of `a` that differs from `b` (null when identical). */
export function toolchainMismatch(a: GateToolchain, b: GateToolchain): keyof GateToolchain | null {
  return TOOLCHAIN_FIELDS.find(k => a[k] !== b[k]) ?? null
}

const strings = (v: unknown): v is string[] =>
  Array.isArray(v) && v.every((t): t is string => typeof t === 'string')

function parseCoverage(v: unknown): TreeCoverage | null {
  if (!v || typeof v !== 'object') return null
  const { kind, checks, lane, ran } = v as Record<string, unknown>
  if (!strings(checks) || !checks.every(c => (VERIFIED_CHECKS as readonly string[]).includes(c)))
    return null
  const verified = checks as VerifiedCheck[]
  if (kind === 'static-only') return verified.length ? { kind, checks: verified } : null
  if (kind === 'suites' && isLane(lane) && strings(ran) && ran.length)
    return { kind, checks: verified, lane, ran }
  return null
}

const RECEIPT_STRINGS = [
  'mergedTreeSha',
  'baseTreeSha',
  'gateFingerprint',
  'branch',
  'headSha',
  'mergedSha',
] as const

function parseReceipt(line: string): TreeVerificationReceipt | null {
  let v: unknown
  try {
    v = JSON.parse(line)
  } catch {
    return null // a torn line from a crashed writer is no receipt (pruned on the next write)
  }
  if (!v || typeof v !== 'object') return null
  const o = v as Record<string, unknown>
  const toolchain = parseToolchain(o.toolchain)
  const coverage = parseCoverage(o.coverage)
  if (toolchain === null || coverage === null || typeof o.passedAt !== 'number') return null
  if (o.v !== TREE_ATTESTATION_VERSION || RECEIPT_STRINGS.some(k => typeof o[k] !== 'string'))
    return null
  const str = o as Record<(typeof RECEIPT_STRINGS)[number], string>
  const { mergedTreeSha, baseTreeSha, gateFingerprint, branch, headSha, mergedSha } = str
  const key = { mergedTreeSha, baseTreeSha, gateFingerprint, toolchain, passedAt: o.passedAt }
  return { v: TREE_ATTESTATION_VERSION, ...key, branch, headSha, mergedSha, coverage }
}

/** The fast-suite attestation of a `suites` receipt; a `static-only` receipt attests no suite (null). */
export function suiteAttestation(r: TreeVerificationReceipt): TreeAttestation | null {
  const { coverage, ...key } = r
  if (coverage.kind === 'static-only') return null
  return { ...key, lane: coverage.lane, ran: coverage.ran, checks: coverage.checks }
}

/** Every well-formed receipt of `file` ([] when it does not exist yet). */
export function readTreeVerificationReceipts(file: string): TreeVerificationReceipt[] {
  let text: string
  try {
    text = readFileSync(file, 'utf8')
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return []
    throw err
  }
  return text
    .split('\n')
    .filter(Boolean)
    .map(parseReceipt)
    .filter((e): e is TreeVerificationReceipt => e !== null)
}

/** The fast-suite attestations of `file`: its `suites` receipts (a `static-only` receipt never counts). */
export function readTreeAttestations(file: string): TreeAttestation[] {
  return readTreeVerificationReceipts(file)
    .map(suiteAttestation)
    .filter((e): e is TreeAttestation => e !== null)
}

export const fresh = (e: Pick<TreeAttestation, 'passedAt'>, now: number): boolean =>
  now - e.passedAt >= 0 && now - e.passedAt <= ATTESTATION_WINDOW_MS

/**
 * Record a clean pre-enqueue pass of `mergedSha` (main `baseSha` + `headSha`) on a tree that has the gate: a `suites`
 * receipt for a `scoped` / `full` selection with >= 1 passed suite, else a `static-only` receipt when it verified
 * >= 1 of `checks` (absent: none claimed). Read + tmp/rename rewrite under the `<file>.lock` writer lock, so a
 * concurrent writer neither drops nor tears an entry.
 */
export function recordTreeAttestation(
  input: {
    git: TreeGit
    repoRoot: string
    baseSha: string
    mergedSha: string
    branch: string
    headSha: string
    selection: string
    ran: readonly string[]
    checks?: readonly VerifiedCheck[]
  },
  opts: { env?: Env; now?: number } = {},
):
  | { recorded: true; receipt: TreeVerificationReceipt; file: string }
  | { recorded: false; reason: string } {
  const { git, repoRoot } = input
  const lane = attestedLane(input.selection)
  const checks = VERIFIED_CHECKS.filter(c => input.checks?.includes(c))
  const ran = [...input.ran].sort()
  const coverage: TreeCoverage | null =
    lane && ran.length
      ? { kind: 'suites', checks, lane, ran }
      : checks.length
        ? { kind: 'static-only', checks }
        : null
  if (!coverage)
    return { recorded: false, reason: lane ? 'no_fast_tests_ran' : 'no_check_verified' }
  const mergedTreeSha = treeOf(git, repoRoot, input.mergedSha)
  const baseTreeSha = treeOf(git, repoRoot, input.baseSha)
  if (!mergedTreeSha || !baseTreeSha) return { recorded: false, reason: 'tree_unresolvable' }
  const gateFingerprint = treeGateFingerprint(git, repoRoot, input.mergedSha)
  if (!gateFingerprint) return { recorded: false, reason: 'no_worker_gate_in_tree' }
  const now = opts.now ?? Date.now()
  const toolchain = gateToolchain(repoRoot, now)
  const receipt: TreeVerificationReceipt = {
    v: TREE_ATTESTATION_VERSION,
    mergedTreeSha,
    baseTreeSha,
    gateFingerprint,
    toolchain,
    passedAt: now,
    branch: input.branch,
    headSha: input.headSha,
    mergedSha: input.mergedSha,
    coverage,
  }
  const file = treeAttestationPath(opts.env)
  const lanes = (c: TreeCoverage) => (c.kind === 'suites' ? c.lane : c.kind)
  const same = (e: TreeVerificationReceipt) =>
    e.mergedTreeSha === mergedTreeSha &&
    e.baseTreeSha === baseTreeSha &&
    e.gateFingerprint === gateFingerprint &&
    toolchainMismatch(e.toolchain, toolchain) === null &&
    lanes(e.coverage) === lanes(coverage)
  mkdirSync(dirname(file), { recursive: true })
  withFileLockSync(
    file,
    () => {
      // TTL-only eviction past the high-water mark: a kept expired row is the `no_ticket_attestation:expired`
      // diagnosis, and a live receipt (a concurrent writer's newer `passedAt` included) is never dropped.
      const rows = readTreeVerificationReceipts(file).filter(e => !same(e))
      const window = { now, windowMs: ATTESTATION_WINDOW_MS, room: ATTESTATION_FILE_HIGH_WATER - 1 }
      const { kept: keep, evicted, liveOverflow } = retainReceiptRows(rows, window)
      if (evicted || liveOverflow)
        process.stderr.write(
          `PRE_ENQUEUE_RECEIPT_EVICTED high_water=${ATTESTATION_FILE_HIGH_WATER} expired_removed=${evicted} ` +
            `live_over_high_water=${liveOverflow}\n`,
        )
      const tmp = `${file}.${process.pid}.${randomUUID()}.tmp`
      writeFileSync(tmp, [...keep, receipt].map(e => `${JSON.stringify(e)}\n`).join(''))
      renameSync(tmp, file)
    },
    RECEIPT_LOCK,
  )
  return { recorded: true, receipt, file }
}

/**
 * pre-enqueue-check.mts entry: record a clean pass (its `{ code, stdout }` git) and log one line on stderr:
 * `PRE_ENQUEUE_RECEIPT` (coverage + the file the merge train reads) or `PRE_ENQUEUE_RECEIPT_SKIPPED reason=…`. A
 * skipped or failed write leaves no attestation (the merge train then runs its full gate).
 */
export function recordPreEnqueuePass(
  input: Omit<Parameters<typeof recordTreeAttestation>[0], 'git'> & {
    git: (cwd: string, args: string[]) => { code: number; stdout: string }
  },
  env: Env,
): void {
  const git: TreeGit = (cwd, args) => {
    const r = input.git(cwd, args)
    return { ok: r.code === 0, out: r.stdout }
  }
  const at = `branch=${input.branch} head=${short(input.headSha)}`
  let line: string
  try {
    const r = recordTreeAttestation({ ...input, git }, { env })
    line = r.recorded
      ? `PRE_ENQUEUE_RECEIPT ${at} tree=${short(r.receipt.mergedTreeSha)} ${coverageField(r.receipt.coverage)} file=${r.file}`
      : `PRE_ENQUEUE_RECEIPT_SKIPPED ${at} reason=${r.reason}`
  } catch (err) {
    line = `PRE_ENQUEUE_RECEIPT_SKIPPED ${at} reason=write_failed:${slug(String((err as Error).message))}`
  }
  process.stderr.write(`${line}\n`)
}

const coverageField = (c: TreeCoverage): string =>
  c.kind === 'suites'
    ? `coverage=suites lane=${c.lane} ran=${c.ran.length} checks=${c.checks.join('+') || '-'}`
    : `coverage=static-only checks=${c.checks.join('+')}`

/** Required fast tests a reduced gate does not run: the attested ones, minus the canary it re-runs. */
export const savedTests = (p: { skipped: number; canary: string | null }): number =>
  p.skipped - (p.canary ? 1 : 0)

/** A gate that never consults the attestations (its own selection / a custom command): `saved_tests=0`. */
export const ownSelectionMiss = (reason: string): AttestedGate => ({
  hit: false,
  reason,
  line: `GATE_TREE_CACHE_MISS tree=- saved_tests=0 reason=${reason}`,
})

/**
 * Fresh suite attestations bound to exactly (tip tree, base tree, gate fingerprint, toolchain), or the first mismatch.
 * Exact-key receipts that are all `static-only` miss as `static_only_receipt:<checks>`: they never cut a fast suite.
 */
export function lookupTreeAttestations(
  input: { git: TreeGit; repo: string; baseSha: string; tipSha: string },
  opts: { env?: Env; now?: number } = {},
):
  | { ok: true; tree: string; entries: TreeAttestation[] }
  | { ok: false; tree: string; reason: string } {
  const env = opts.env ?? process.env
  const tree = treeOf(input.git, input.repo, input.tipSha) ?? ''
  if (env[BYPASS_ENV] === '1') return { ok: false, tree, reason: 'bypass' }
  const baseTree = treeOf(input.git, input.repo, input.baseSha)
  if (!tree || !baseTree) return { ok: false, tree, reason: 'tree_unresolvable' }
  const now = opts.now ?? Date.now()
  const all = readTreeVerificationReceipts(treeAttestationPath(env))
  let entries = all.filter(e => e.mergedTreeSha === tree)
  if (!entries.length) return { ok: false, tree, reason: 'no_attestation' }
  entries = entries.filter(e => e.baseTreeSha === baseTree)
  if (!entries.length) return { ok: false, tree, reason: 'base_tree_mismatch' }
  const fp = treeGateFingerprint(input.git, input.repo, input.tipSha)
  entries = entries.filter(e => e.gateFingerprint === fp)
  if (!fp || !entries.length) return { ok: false, tree, reason: 'gate_fingerprint_mismatch' }
  const toolchain = gateToolchain(input.repo, now)
  const differs = entries.map(e => toolchainMismatch(e.toolchain, toolchain))
  if (!differs.includes(null))
    return { ok: false, tree, reason: `toolchain_mismatch:${differs[0]}` }
  entries = entries.filter((_, i) => differs[i] === null)
  entries = entries.filter(e => fresh(e, now))
  if (!entries.length) return { ok: false, tree, reason: 'expired' }
  const suites = entries.map(suiteAttestation).filter((e): e is TreeAttestation => e !== null)
  if (suites.length) return { ok: true, tree, entries: suites }
  const verified = VERIFIED_CHECKS.filter(c => entries.some(e => e.coverage.checks.includes(c)))
  return { ok: false, tree, reason: `static_only_receipt:${verified.join('+')}` }
}

/**
 * Pure: the reduced gate's test list for `required` given fresh exact-key attestations, or the miss reason. The
 * attestation leaving the smallest residual wins.
 */
export function planAttestedGate(
  required: { lane: GateLane | null; tests: readonly string[] },
  entries: readonly TreeAttestation[],
):
  | {
      hit: true
      files: string[]
      entry: TreeAttestation
      residual: string[]
      skipped: number
      canary: string | null
    }
  | { hit: false; reason: string } {
  const lane = required.lane
  if (!lane) return { hit: false, reason: 'gate_lane_runs_no_fast_tests' }
  if (required.tests.length === 0) return { hit: false, reason: 'no_required_fast_tests' }
  const wide = entries.filter(e => LANE_RANK[e.lane] >= LANE_RANK[lane])
  if (!wide.length) return { hit: false, reason: `lane_narrower_than_required:${lane}` }
  const want = [...new Set(required.tests)].sort()
  const best = wide
    .map(entry => {
      const ran = new Set(entry.ran)
      return { entry, ran, residual: want.filter(t => !ran.has(t)) }
    })
    .sort((a, b) => a.residual.length - b.residual.length)[0]!
  const skipped = want.length - best.residual.length
  if (skipped === 0) return { hit: false, reason: 'no_required_test_attested' }
  const canary = best.residual.length ? null : want.find(t => best.ran.has(t))!
  const files = canary ? [canary] : best.residual
  if (!files.every(f => SHARD_FILE_RE.test(f))) return { hit: false, reason: 'unsafe_test_path' }
  return { hit: true, files, entry: best.entry, residual: best.residual, skipped, canary }
}

export type TipInput = {
  repo: string
  baseSha: string
  tipSha: string
  baseRef: string
  git: TreeGit
}
export type RunInTip = (args: string[]) => Promise<{ stdout: string }>

/** `bash <args>` in checkout `cwd` (plan wall clock, 64 MiB of output). */
export const runInCheckout =
  (cwd: string, env: NodeJS.ProcessEnv): RunInTip =>
  args =>
    runFile('bash', args, { cwd, env, timeout: PLAN_TIMEOUT_MS, maxBuffer: 64 << 20 })

/**
 * Runs `fn` on a detached worktree of `tipSha` (dependency trees linked, merge-gate env for its children), then
 * removes it. A failed `worktree add` or a throw of `fn` is a `{ ok: false }` reason. Never throws.
 */
export async function inTipWorktree<T extends { ok: true }>(
  input: TipInput,
  fn: (wt: string, run: RunInTip) => Promise<T | { ok: false; reason: string }>,
): Promise<T | { ok: false; reason: string }> {
  const { repo, git } = input
  const wt = mkdtempSync(join(resolveKovoTmpDir(), 'kovo-tree-attest-'))
  rmSync(wt, { recursive: true, force: true })
  try {
    const add = git(repo, ['worktree', 'add', '--quiet', '--detach', wt, input.tipSha])
    if (!add.ok) return { ok: false, reason: 'plan_worktree_failed' }
    linkWorktreeDeps(repo, wt, WORKTREE_DEP_LINKS)
    const env = {
      ...process.env,
      KOVO_CONTRACT_BASE: input.baseSha,
      KOVO_GATE_BASE_REF: input.baseSha,
      KOVO_MERGE_STREAM_BASE: input.baseRef,
      KOVO_MERGE_BATCH_TIP: input.tipSha,
    }
    return await fn(wt, runInCheckout(wt, env))
  } catch (err) {
    const msg = String((err as Error).message ?? err).split('\n')[0]!
    return { ok: false, reason: `plan_failed:${msg.replace(/\s+/g, '_')}` }
  } finally {
    git(repo, ['worktree', 'remove', '--force', wt])
    rmSync(wt, { recursive: true, force: true })
  }
}

/** `worker-gate.sh --print-plan` (+ the runner inventory on the full lane) inside a tip checkout. */
export async function planInTip(run: RunInTip): Promise<RequiredGateTests> {
  const plan = JSON.parse((await run(['scripts/worker-gate.sh', '--print-plan'])).stdout) as Record<
    string,
    unknown
  >
  const { mode, fastTestMode, scopedTestFiles } = plan
  const reason = `plan mode=${String(mode)} fast=${String(fastTestMode)}`
  if (mode === 'docs-only' || !isLane(fastTestMode))
    return { ok: true, lane: null, tests: [], reason }
  if (fastTestMode === 'scoped') {
    const tests = Array.isArray(scopedTestFiles) ? scopedTestFiles : null
    if (!tests || !tests.every(t => typeof t === 'string'))
      return { ok: false, reason: 'plan_off_contract' }
    return { ok: true, lane: 'scoped', tests, reason }
  }
  const inventoryArgs = [
    '--check-only',
    '--json',
    '--suites-only',
    '--quarantine',
    'tests/QUARANTINE.json',
  ]
  const inv = JSON.parse((await run(['scripts/run-fast-tests.sh', ...inventoryArgs])).stdout) as {
    ok?: unknown
    selectedFiles?: unknown
  }
  const files = inv.selectedFiles
  if (inv.ok !== true || !Array.isArray(files) || !files.every(f => typeof f === 'string'))
    return { ok: false, reason: 'inventory_off_contract' }
  return { ok: true, lane: 'full', tests: files, reason }
}

/**
 * The tip's merge-gate fast lane: `worker-gate.sh --print-plan` under the merge gate's env (`scoped` = its
 * `scopedTestFiles`; `full` = the runner's `--check-only` inventory). remote-sharded-gate `tipExecutor` decides
 * where: a detached local worktree of `tipSha`, or (registry parks `local`) the tip's own `required-gate-tests` CLI
 * on a pool node, never a local worktree then. Unplaced / failed: a miss reason. Never throws.
 */
export async function requiredGateTests(input: TipInput): Promise<RequiredGateTests> {
  const rsg = await import('./remote-sharded-gate.mts')
  const where = rsg.tipExecutor()
  switch (where.kind) {
    case 'unplaced':
      return { ok: false, reason: `plan_unplaced:${slug(where.reason)}` }
    case 'pool': {
      if (!SHA_RE.test(input.tipSha)) return { ok: false, reason: 'plan_tip_sha_invalid' }
      const cmd = `KOVO_MERGE_BATCH_TIP=${input.tipSha} node ${HOST_CLI} required-gate-tests`
      const at = { repo: input.repo, tipSha: input.tipSha, baseSha: input.baseSha }
      const label = `tree-attestation plan ${short(input.tipSha)}`
      const p = await rsg.planOnPoolTip({ ...at, baseRef: input.baseRef, cmd, label })
      return p.kind === 'failed'
        ? { ok: false, reason: `pool_plan_failed:${slug(p.reason)}` }
        : requiredOf(p.value)
    }
    case 'local':
      return inTipWorktree(input, (_wt, run) => planInTip(run))
    default:
      return assertNever(where)
  }
}

/** The delta-reuse gate line tag (`GATE_TREE_CACHE_DELTA ...`); perf-telemetry-layers.mts matches it. */
export const GATE_TREE_CACHE_DELTA_TAG = 'GATE_TREE_CACHE_DELTA'
/** The exact-tree reuse gate line tag (`GATE_TREE_CACHE_HIT ...`); perf-telemetry-layers.mts matches it. */
export const GATE_TREE_CACHE_HIT_TAG = 'GATE_TREE_CACHE_HIT'
/** The tip-relative path of this module (its CLI runs from a pool node's tip checkout). */
const HOST_CLI = 'scripts/lib/pre-enqueue-tree-attestation.mts'
export const SHA_RE = /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/
export const slug = (why: string): string => why.split('\n')[0]!.replace(/\s+/g, '_')

/** A pool node's `required-gate-tests` answer; anything off-contract is a miss reason. */
export function requiredOf(v: unknown): RequiredGateTests {
  const o = (v ?? {}) as Partial<Record<'ok' | 'lane' | 'tests' | 'reason', unknown>>
  if (o.ok === false && typeof o.reason === 'string') return { ok: false, reason: o.reason }
  const { lane, tests, reason } = o
  const laneOk = lane === null || isLane(lane)
  const testsOk = Array.isArray(tests) && tests.every(t => typeof t === 'string')
  if (o.ok !== true || !laneOk || !testsOk || typeof reason !== 'string')
    return { ok: false, reason: 'pool_plan_off_contract' }
  return { ok: true, lane, tests, reason }
}

/**
 * merge-batch's default-gate entry: the attested reduced gate command for (baseSha, tipSha), or a miss. Plans the
 * tip only when a fresh exact-key attestation (or a delta base) exists, so a miss costs a few `git` calls.
 */
export async function resolveAttestedGate(
  input: TipInput,
  opts: {
    env?: Env
    now?: number
    plan?: typeof requiredGateTests
  } = {},
): Promise<AttestedGate> {
  const found = lookupTreeAttestations(input, opts)
  const miss = (reason: string, delta = ''): AttestedGate => ({
    hit: false,
    reason,
    line: `GATE_TREE_CACHE_MISS tree=${short(found.tree) || '-'} saved_tests=0${delta && ` delta=${delta}`} reason=${reason}`,
  })
  if (!found.ok) {
    if (found.reason === 'bypass' || found.reason === 'tree_unresolvable') return miss(found.reason)
    const { resolveDeltaGate } = await import('./pre-enqueue-multi-delta.mts')
    const d = await resolveDeltaGate(input, found.tree, opts)
    return d.hit ? d : miss(found.reason, d.reason)
  }
  const required = await (opts.plan ?? requiredGateTests)(input)
  if (!required.ok) return miss(required.reason)
  const p = planAttestedGate(required, found.entries)
  if (!p.hit) return miss(p.reason)
  const requiredLane = required.lane!
  const fields = [
    `tree=${found.tree} lane=${p.entry.lane} saved_tests=${savedTests(p)} required_lane=${requiredLane}`,
    `skipped=${p.skipped} residual=${p.residual.length}${p.canary ? ` canary=${p.canary}` : ''}`,
    `branch=${p.entry.branch} head=${short(p.entry.headSha)} verified=${p.entry.checks.join('+') || '-'}`,
  ]
  return { ...p, requiredLane, line: `${GATE_TREE_CACHE_HIT_TAG} ${fields.join(' ')}` }
}

// --- Content-addressed check memo (CPU-EFFICIENCY-LAYER2: b) ------------------------------------------------------
/*
 * One clean PASS of one check kind (`tsc`, `static:<spec id>:<argv digest>`) on one immutable checkout, keyed by
 * (repository common dir, HEAD tree SHA, base commit SHA, node version, installed TypeScript version, installed-deps
 * digest, kind): `<KOVO_GATE_MEMO_DIR | ~/.cache/kovo-gate-memo>/<sha256 of the key>.json`, written tmp + rename.
 * A FAIL is never recorded; a checkout with tracked changes, `KOVO_GATE_NO_MEMO=1`, an unresolvable ref, a missing /
 * corrupt / foreign / expired (> GATE_MEMO_WINDOW_MS) entry all run the check fresh (fail open to the real check).
 */
const GATE_MEMO_VERSION = 'gate-memo-v1'
const GATE_MEMO_WINDOW_MS = 60 * 60_000
/** Bounds the memo directory's file count (expired entries go first, then the oldest), not a work budget. */
// kovo-cap: physical:GATE_MEMO_DIR_ENTRIES
const GATE_MEMO_DIR_ENTRIES = 512
const NO_MEMO_ENV = 'KOVO_GATE_NO_MEMO'
const MEMO_DIR_ENV = 'KOVO_GATE_MEMO_DIR'
const MEMO_FILE_RE = /^[0-9a-f]{64}\.json$/

/** A clean checkout's memo: `hit(kind)` logs `PRE_ENQUEUE_MEMO_HIT`; `pass(kind)` records a PASS (never throws). */
export interface GateMemo {
  readonly tree: string
  hit: (kind: string) => boolean
  pass: (kind: string) => void
}

const memoLog = (line: string) => process.stderr.write(`${line}\n`)

/** The memo of checkout `cwd` against base `base`; null (always run fresh) when bypassed, unresolvable or dirty. */
export function openGateMemo(
  cwd: string,
  base: string,
  env: Env,
  now: () => number = Date.now,
): GateMemo | null {
  if (env[NO_MEMO_ENV] === '1') return null
  const git = (args: string[]) => {
    const r = spawnSync('git', ['-C', cwd, ...args], { encoding: 'utf8', maxBuffer: 1 << 20 })
    return r.status === 0 ? String(r.stdout).trim() : null
  }
  const refs = git(['rev-parse', '--path-format=absolute', '--git-common-dir', 'HEAD^{tree}'])
  const baseSha = git(['rev-parse', '--verify', '--quiet', `${base}^{commit}`])
  const [repo, tree] = refs?.split('\n') ?? []
  if (!repo || !tree || !baseSha) return null
  // Only an unmodified checkout of the tree is that tree (untracked dependency links / build info do not count).
  if (git(['status', '--porcelain', '--untracked-files=no']) !== '') return null
  const { deps, ts, node } = gateToolchain(cwd, now())
  const dir = env[MEMO_DIR_ENV]?.trim() || join(homedir(), '.cache', 'kovo-gate-memo')
  const keyOf = (kind: string) => ({
    v: GATE_MEMO_VERSION,
    repo,
    tree,
    base: baseSha,
    node,
    ts,
    deps,
    kind,
  })
  const fileOf = (kind: string) => join(dir, `${sha256(JSON.stringify(keyOf(kind)))}.json`)
  const tag = (kind: string) => `check=${kind} tree=${short(tree)} base=${short(baseSha)}`
  return {
    tree,
    hit: kind => {
      const why = memoMiss(fileOf(kind), JSON.stringify(keyOf(kind)), now())
      if (why === 'unreadable') memoLog(`PRE_ENQUEUE_MEMO_MISS ${tag(kind)} reason=${why}`)
      if (why === null) memoLog(`PRE_ENQUEUE_MEMO_HIT ${tag(kind)}`)
      return why === null
    },
    pass: kind => {
      try {
        mkdirSync(dir, { recursive: true })
        const file = fileOf(kind)
        const tmp = `${file}.${process.pid}.${randomUUID()}.tmp`
        writeFileSync(tmp, `${JSON.stringify({ key: keyOf(kind), passedAt: now() })}\n`)
        renameSync(tmp, file)
        pruneGateMemo(dir, now())
      } catch (err) {
        memoLog(`PRE_ENQUEUE_MEMO_WRITE_FAILED ${tag(kind)} error=${(err as Error).message}`)
      }
    },
  }
}

/** Why `file` is no fresh PASS of exactly `key` (null: a hit). */
function memoMiss(file: string, key: string, now: number): string | null {
  let text: string
  try {
    text = readFileSync(file, 'utf8')
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === 'ENOENT' ? 'absent' : 'unreadable'
  }
  let entry: { key?: unknown; passedAt?: unknown }
  try {
    entry = JSON.parse(text) as typeof entry
  } catch {
    return 'unreadable' // a corrupt entry is a miss: the check runs fresh and rewrites it
  }
  if (JSON.stringify(entry?.key) !== key) return 'foreign'
  const age = typeof entry.passedAt === 'number' ? now - entry.passedAt : -1
  return age >= 0 && age <= GATE_MEMO_WINDOW_MS ? null : 'expired'
}

/** Drop expired entries, then the oldest beyond GATE_MEMO_DIR_ENTRIES (`PRE_ENQUEUE_MEMO_PRUNED` telemetry). */
function pruneGateMemo(dir: string, now: number): void {
  const entries = readdirSync(dir)
    .filter(f => MEMO_FILE_RE.test(f))
    .map(f => ({ f, at: statSync(join(dir, f), { throwIfNoEntry: false })?.mtimeMs ?? 0 }))
    .sort((a, b) => b.at - a.at)
  const drop = entries.filter(
    (e, i) => i >= GATE_MEMO_DIR_ENTRIES || now - e.at > GATE_MEMO_WINDOW_MS,
  )
  for (const e of drop) rmSync(join(dir, e.f), { force: true })
  const capped = Math.max(0, entries.length - GATE_MEMO_DIR_ENTRIES)
  if (capped)
    memoLog(`PRE_ENQUEUE_MEMO_PRUNED dir_entries=${GATE_MEMO_DIR_ENTRIES} removed=${capped}`)
}

/** `node scripts/lib/pre-enqueue-tree-attestation.mts required-gate-tests`: this checkout's plan (requiredGateTests). */
async function cli(argv: readonly string[]): Promise<void> {
  if (argv[0] !== 'required-gate-tests' || argv.length !== 1)
    throw new Error('usage: pre-enqueue-tree-attestation.mts required-gate-tests')
  const { emitTipPlan } = await import('./remote-sharded-gate.mts')
  emitTipPlan(await planInTip(runInCheckout(process.cwd(), process.env)))
}

const entry = process.argv[1]
if (entry && existsSync(entry) && import.meta.url === pathToFileURL(realpathSync(entry)).href) {
  cli(process.argv.slice(2)).catch((err: unknown) => {
    process.stderr.write(`pre-enqueue-tree-attestation: ${(err as Error)?.message ?? err}\n`)
    process.exitCode = 2
  })
}
