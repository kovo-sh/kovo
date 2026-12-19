/**
 * Delta reuse of a PRE_ENQUEUE_CHECK tree receipt by the merge train (TRAIN-SPEED: a; receipts and the exact-tree
 * path live in `pre-enqueue-tree-attestation.mts`).
 *
 * When no receipt matches the train's tree exactly (main moved, or a coalesced batch), the newest fresh `suites`
 * receipt (same gate fingerprint + toolchain) of each branch head the tip merges is a candidate
 * (`lookupDeltaAttestations`). When no merged head has one, the miss names the last filter that emptied the
 * candidates (typed `TicketAttestationMiss`: `no_ticket_attestation:<missing|expired|fingerprint_changed|
 * toolchain_changed:<field>|docs_or_static_only>`).
 *
 * Every candidate's own `git diff-tree --raw` delta (its merged tree -> the tip tree) is judged on its own: a delta
 * touching `src/server/kernel/**`, `src/server/proof-kernel/**`, a kernel manifest, a package manifest, a lockfile, a
 * tsconfig, an opaque entry (symlink / submodule / type change / unmerged), deleting a test, or a git error REFUSES
 * that receipt (it attests nothing across the delta). Each surviving delta is planned in two halves:
 *   - host (read-only git, this object store): the changed tests are classified against the attested tree and the tip
 *     tree (`git ls-tree` / `git show`, `classifyChangedTests`): a modified or deleted kernel-named / kernel-critical /
 *     kernel-tagged test refuses the receipt, a brand-new one is handed on;
 *   - tip checkout: the merge gate's graph selector per delta (`selectGraphTests`: kernel-manifest check + the delta's
 *     closure + always-on spine + opaque suites; FULL refuses the receipt) and the tip's required lane once
 *     (`planInTip`). remote-sharded-gate `tipExecutor` decides where: a detached local worktree, or (registry parks
 *     `local`) this module's `delta-gate-tests` CLI in a pool node's tip checkout, which never needs an attested tree.
 * pre-enqueue-multi-delta.mts unions the credits: a required suite is attested iff some unrefused receipt ran it and
 * that receipt's own delta cannot reach it.
 */
import { existsSync, realpathSync } from 'node:fs'
import { pathToFileURL } from 'node:url'
import {
  classifyChangedTests,
  selectGraphTests,
  type ChangedTestVerdict,
  type MergeGraphSelection,
} from './gate-graph-select.mts'
import { gateToolchain, type GateToolchain } from './gate-tree-cache.mts'
import { assertNever } from './merge-infra-verdict.mts'
import {
  fresh,
  inTipWorktree,
  planInTip,
  readTreeVerificationReceipts,
  requiredOf,
  runInCheckout,
  SHA_RE,
  short,
  slug,
  suiteAttestation,
  toolchainMismatch,
  treeAttestationPath,
  treeGateFingerprint,
  type RequiredGateTests,
  type RunInTip,
  type TipInput,
  type TreeAttestation,
  type TreeGit,
} from './pre-enqueue-tree-attestation.mts'

/** Delta paths that refuse a receipt: kernel files, kernel manifests, dependency manifests / lockfiles, TS configs. */
const DELTA_BLOCKERS: ReadonlyArray<readonly [RegExp, string]> = [
  [/^src\/server\/(?:kernel|proof-kernel)\//, 'kernel'],
  [/(?:^|\/)kernel-manifest\.json$/, 'kernel_manifest'],
  [/(?:^|\/)package\.json$/, 'package_manifest'],
  [
    /(?:^|\/)(?:package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|bun\.lockb|[^/]+\.lock)$/,
    'lockfile',
  ],
  [/(?:^|\/)tsconfig[^/]*\.json$/, 'tsconfig'],
]
/** `git diff-tree --raw` header (`--no-renames`: no similarity score): old mode, new mode, blobs, status. */
const RAW_HEADER_RE = /^:([0-7]{6}) ([0-7]{6}) [0-9a-f]+ [0-9a-f]+ ([ACDMTUX])$/
/** Modes a reachability walk can read: a regular file, or absent on one side (000000). */
const PLAIN_MODES: ReadonlySet<string> = new Set(['000000', '100644', '100755'])
/** `git ls-tree` row of a regular (non-symlink, non-submodule) file. */
const REGULAR_BLOB_RE = /^100(?:644|755) blob /
/** The tip-relative path of this module (its CLI runs from a pool node's tip checkout). */
const DELTA_CLI = 'scripts/lib/pre-enqueue-tree-delta.mts'
/** base64url JSON delta list (`encodeDeltas`) handed to the pool node's `delta-gate-tests`. */
const DELTA_PLAN_ENV = 'KOVO_TREE_DELTA_PLAN'
/**
 * The base64url plan rides inline in the tip command (`--gate-cmd` argv here, `bash -c <cmd>` on the node), and
 * one argv string must stay under Linux MAX_ARG_STRLEN (128 KiB) after the remote wrapper embeds it twice; a larger
 * plan is a clean miss (full gate), never an E2BIG out of spawn.
 */
// kovo-cap: physical:GATE_DELTA_PLAN_ARGV_BYTES
const DELTA_PLAN_ARGV_BYTES = 48 * 1024
type Env = Record<string, string | undefined>
type Miss = { ok: false; reason: string }

/** One delta planned in a tip checkout: its changed paths and the brand-new kernel tests the host classified. */
export interface TipDelta {
  readonly files: readonly string[]
  readonly newKernelTests: readonly string[]
}
/** The tip's required lane plus one graph selection per delta, index-aligned (`ok: false`: a miss reason). */
export type TipDeltaPlan =
  | {
      ok: true
      required: Extract<RequiredGateTests, { ok: true }>
      selections: MergeGraphSelection[]
    }
  | Miss
/** One delta base after planning: `rerun` = every suite its delta can reach, or why it attests nothing. */
export type ReceiptDelta =
  | { readonly kind: 'planned'; readonly base: DeltaBase; readonly rerun: readonly string[] }
  | { readonly kind: 'refused'; readonly base: DeltaBase; readonly reason: string }
/** The tip's required lane plus every delta base's verdict, smallest delta first. */
export type DeltaGatePlan =
  | {
      ok: true
      required: Extract<RequiredGateTests, { ok: true }>
      receipts: ReceiptDelta[]
    }
  | Miss

/**
 * One changed path between two trees (`deleted`: absent from the newer tree; `opaque`: a symlink, submodule, type
 * change or unmerged entry no reachability walk can see through).
 */
interface DeltaPath {
  path: string
  deleted: boolean
  opaque: boolean
}

/** `git diff-tree -r --raw` of tree `from` -> tree `to`; null on a git error or off-contract output. */
function treeDelta(git: TreeGit, repo: string, from: string, to: string): DeltaPath[] | null {
  const r = git(repo, ['diff-tree', '-r', '-z', '--no-renames', '--raw', from, to])
  if (!r.ok) return null
  const parts = r.out.split('\0')
  if (parts.at(-1) === '') parts.pop()
  if (parts.length % 2 !== 0) return null
  const out: DeltaPath[] = []
  for (let i = 0; i < parts.length; i += 2) {
    const m = RAW_HEADER_RE.exec(parts[i]!)
    const path = parts[i + 1]!
    if (!m || !path) return null
    const [, oldMode, newMode, status] = m
    const plain = PLAIN_MODES.has(oldMode!) && PLAIN_MODES.has(newMode!) && 'ACDM'.includes(status!)
    out.push({ path, deleted: status === 'D', opaque: !plain })
  }
  return out
}

/** Why `delta` refuses its receipt (kernel / manifest / lockfile / tsconfig / opaque / deleted test), or null. */
function deltaBlocker(delta: readonly DeltaPath[]): string | null {
  for (const d of delta) {
    const hit = DELTA_BLOCKERS.find(([re]) => re.test(d.path))
    if (hit) return `${hit[1]}_delta:${d.path}`
    if (d.opaque) return `opaque_delta:${d.path}`
    if (d.deleted && d.path.startsWith('tests/')) return `deleted_test_delta:${d.path}`
  }
  return null
}

/**
 * Branch heads the tip merges: every commit on the first-parent chain `baseSha..tipSha` and each of their parents
 * (buildTip fast-forwards to a head or merges it as a second parent). Null on a git error.
 */
function mergedHeads(
  git: TreeGit,
  repo: string,
  baseSha: string,
  tipSha: string,
): Set<string> | null {
  const r = git(repo, ['rev-list', '--first-parent', '--parents', tipSha, `^${baseSha}`])
  if (!r.ok) return null
  return new Set(r.out.split(/\s+/).filter(Boolean))
}

/**
 * Why no merged head has a usable `suites` receipt: the last filter that emptied the candidates. `missing`: no receipt
 * names a merged head on another tree (the ticket sha was never attested, or the receipt aged out of the file).
 */
type TicketAttestationMiss =
  | { readonly kind: 'missing' }
  | { readonly kind: 'expired' }
  | { readonly kind: 'fingerprint_changed' }
  | { readonly kind: 'toolchain_changed'; readonly field: keyof GateToolchain }
  | { readonly kind: 'docs_or_static_only' }

/** The `no_ticket_attestation:<kind>` miss reason (`GATE_TREE_CACHE_MISS ... delta=<reason>`). */
function ticketMissReason(m: TicketAttestationMiss): string {
  switch (m.kind) {
    case 'missing':
    case 'expired':
    case 'fingerprint_changed':
    case 'docs_or_static_only':
      return `no_ticket_attestation:${m.kind}`
    case 'toolchain_changed':
      return `no_ticket_attestation:toolchain_changed:${m.field}`
    default:
      return assertNever(m)
  }
}

/**
 * The newest usable `suites` receipt per merged head (another merged tree than `tree`), or why there is none: the
 * last filter that emptied the merged heads' receipts.
 */
function ticketAttestations(
  file: string,
  heads: ReadonlySet<string>,
  key: { tree: string; fp: string; repo: string; now: number },
): { ok: true; tickets: TreeAttestation[] } | { ok: false; miss: TicketAttestationMiss } {
  const why = (miss: TicketAttestationMiss) => ({ ok: false, miss }) as const
  const { tree, fp, now } = key
  let left = readTreeVerificationReceipts(file).filter(
    e => heads.has(e.headSha) && e.mergedTreeSha !== tree,
  )
  if (!left.length) return why({ kind: 'missing' })
  left = left.filter(e => fresh(e, now))
  if (!left.length) return why({ kind: 'expired' })
  left = left.filter(e => e.gateFingerprint === fp)
  if (!left.length) return why({ kind: 'fingerprint_changed' })
  const toolchain = gateToolchain(key.repo, now)
  const differs = left.map(e => toolchainMismatch(e.toolchain, toolchain))
  const field = differs.find(d => d !== null)
  if (!differs.includes(null) && field) return why({ kind: 'toolchain_changed', field })
  left = left.filter((_, i) => differs[i] === null)
  const newest = new Map<string, TreeAttestation>()
  for (const e of left.map(suiteAttestation)) {
    if (e === null) continue
    const prev = newest.get(e.headSha)
    if (!prev || e.passedAt > prev.passedAt) newest.set(e.headSha, e)
  }
  if (newest.size === 0) return why({ kind: 'docs_or_static_only' })
  return { ok: true, tickets: [...newest.values()] }
}

/** A fresh merged-head receipt whose delta to the tip tree (`files`) no blocker refuses. */
export interface DeltaBase {
  readonly entry: TreeAttestation
  readonly files: string[]
}

/**
 * The delta bases of the train's tip `tree`: the newest fresh attestation (same gate fingerprint + toolchain, another
 * merged tree) of each branch head the tip merges, smallest delta first, each judged on its own delta. A git error,
 * an empty delta or a blocking path refuses that receipt only; when every receipt is refused, the smallest delta's
 * refusal is the miss reason.
 */
export function lookupDeltaAttestations(
  input: { git: TreeGit; repo: string; baseSha: string; tipSha: string },
  tree: string,
  opts: { env?: Env; now?: number },
): { ok: true; bases: DeltaBase[]; refused: string[] } | Miss {
  const { git, repo } = input
  const now = opts.now ?? Date.now()
  const fp = treeGateFingerprint(git, repo, input.tipSha)
  if (!fp) return { ok: false, reason: 'gate_fingerprint_mismatch' }
  const heads = mergedHeads(git, repo, input.baseSha, input.tipSha)
  if (!heads) return { ok: false, reason: 'tip_history_unreadable' }
  const file = treeAttestationPath(opts.env ?? process.env)
  const found = ticketAttestations(file, heads, { tree, fp, repo, now })
  if (!found.ok) return { ok: false, reason: ticketMissReason(found.miss) }
  const size = (d: DeltaPath[] | null) => d?.length ?? Number.POSITIVE_INFINITY
  const ranked = found.tickets
    .map(entry => ({ entry, delta: treeDelta(git, repo, entry.mergedTreeSha, tree) }))
    .sort((a, b) => size(a.delta) - size(b.delta) || b.entry.passedAt - a.entry.passedAt)
  const bases: DeltaBase[] = []
  const refused: string[] = []
  for (const { entry, delta } of ranked) {
    const why = !delta
      ? 'attested_tree_unresolvable'
      : delta.length
        ? deltaBlocker(delta)
        : 'empty_delta'
    if (why) refused.push(why)
    else bases.push({ entry, files: delta!.map(d => d.path) })
  }
  if (!bases.length) return { ok: false, reason: refused[0]! }
  return { ok: true, bases, refused }
}

/**
 * Host-side, read-only: classify the delta's changed tests on the attested tree vs the tip tree (`git ls-tree` /
 * `git show` in this object store; no worktree). A git error is FULL (fail-closed).
 */
export function classifyDeltaTests(
  git: TreeGit,
  repo: string,
  files: readonly string[],
  trees: { attested: string; tip: string },
): ChangedTestVerdict {
  /** `file`'s ls-tree row in `rev` ('' when absent); throws on a git error. */
  const row = (rev: string, file: string): string => {
    const r = git(repo, ['ls-tree', '--end-of-options', rev, '--', file])
    if (!r.ok) throw new Error(`ls-tree ${short(rev)} ${file} failed`)
    return r.out
  }
  const source = (rev: string, file: string): string[] => {
    if (!row(rev, file)) return []
    const r = git(repo, ['show', `${rev}:${file}`])
    if (!r.ok) throw new Error(`show ${short(rev)}:${file} failed`)
    return [r.out]
  }
  try {
    return classifyChangedTests(files, file => ({
      sources: () => [...source(trees.attested, file), ...source(trees.tip, file)],
      brandNew: () => !row(trees.attested, file) && REGULAR_BLOB_RE.test(row(trees.tip, file)),
    }))
  } catch (err) {
    return {
      kind: 'full',
      reason: `test classification error (fail-closed): ${(err as Error).message}`,
    }
  }
}

const selectionMissReason = (reason: string): string =>
  `selection_full:${reason.replace(/\s+/g, '_')}`

/**
 * Tip checkout `root`: the graph selection of each delta (tests pre-classified on the host) + the tip's required
 * lane. Every delta selecting FULL is a miss before the lane is planned.
 */
export async function deltaPlanInCheckout(
  root: string,
  deltas: readonly TipDelta[],
  run: RunInTip,
): Promise<TipDeltaPlan> {
  // The deltas' attested base trees live on the host, not in this tip checkout: changed modules observe (fail closed).
  const selections = deltas.map(d =>
    selectGraphTests(root, d.files, () => ({ kind: 'scoped', newKernelTests: d.newKernelTests }), {
      kind: 'unknown',
    }),
  )
  const full = selections.find(sel => sel.kind === 'full')
  if (full && selections.every(sel => sel.kind === 'full'))
    return { ok: false, reason: selectionMissReason(full.reason) }
  const required = await planInTip(run)
  if (!required.ok) return required
  return { ok: true, required, selections }
}

const strings = (v: unknown): v is string[] =>
  Array.isArray(v) && v.every((t): t is string => typeof t === 'string')

/** One pool-node selection; null when off contract. */
function selectionOf(v: unknown): MergeGraphSelection | null {
  const { kind, reason, selectedTests, fastTestCount } = (v ?? {}) as Record<string, unknown>
  if (typeof reason !== 'string') return null
  if (kind === 'full') return { kind, reason }
  const graphOk = kind === 'graph' && strings(selectedTests) && typeof fastTestCount === 'number'
  return graphOk ? { kind, reason, selectedTests, fastTestCount } : null
}

/** A pool node's `delta-gate-tests` answer for `count` deltas; anything off-contract is a miss reason. */
function tipDeltaPlanOf(v: unknown, count: number): TipDeltaPlan {
  const o = (v ?? {}) as Partial<Record<'ok' | 'reason' | 'required' | 'selections', unknown>>
  if (o.ok === false && typeof o.reason === 'string') return { ok: false, reason: o.reason }
  const required = requiredOf(o.required)
  const selections = Array.isArray(o.selections) ? o.selections.map(selectionOf) : []
  const selOk = selections.length === count && selections.every(sel => sel !== null)
  if (o.ok !== true || !required.ok || !selOk)
    return { ok: false, reason: 'pool_plan_off_contract' }
  return { ok: true, required, selections: selections as MergeGraphSelection[] }
}

/** base64url `{ paths, deltas: [{ files: <indices into paths>, newKernelTests }] }`: each path ships once. */
function encodeDeltas(deltas: readonly TipDelta[]): string {
  const paths = [...new Set(deltas.flatMap(d => d.files))]
  const at = new Map(paths.map((p, i) => [p, i]))
  const wire = deltas.map(d => ({
    files: d.files.map(f => at.get(f)!),
    newKernelTests: d.newKernelTests,
  }))
  return Buffer.from(JSON.stringify({ paths, deltas: wire })).toString('base64url')
}

function decodeDeltas(raw: string): TipDelta[] {
  const plan = JSON.parse(Buffer.from(raw, 'base64url').toString('utf8')) as Record<string, unknown>
  const { paths, deltas } = plan ?? {}
  if (!strings(paths) || !Array.isArray(deltas) || !deltas.length)
    throw new Error(`${DELTA_PLAN_ENV} off contract`)
  return deltas.map((d: unknown) => {
    const { files, newKernelTests } = (d ?? {}) as Record<string, unknown>
    const idx = Array.isArray(files) ? files : []
    const resolved = idx.map(i => (Number.isInteger(i) ? paths[i as number] : undefined))
    if (!idx.length || !strings(resolved) || !strings(newKernelTests))
      throw new Error(`${DELTA_PLAN_ENV} off contract`)
    return { files: resolved, newKernelTests }
  })
}

/** The tip-checkout plan of `deltas`: a detached local worktree, or the `delta-gate-tests` CLI on a pool node. */
async function planDeltasInTip(
  input: TipInput,
  deltas: readonly TipDelta[],
): Promise<TipDeltaPlan> {
  const tip = input.tipSha
  const rsg = await import('./remote-sharded-gate.mts')
  const where = rsg.tipExecutor()
  switch (where.kind) {
    case 'unplaced':
      return { ok: false, reason: `plan_unplaced:${slug(where.reason)}` }
    case 'pool': {
      if (!SHA_RE.test(tip)) return { ok: false, reason: 'plan_tip_sha_invalid' }
      const payload = encodeDeltas(deltas)
      if (payload.length > DELTA_PLAN_ARGV_BYTES)
        return { ok: false, reason: `delta_plan_over_${DELTA_PLAN_ARGV_BYTES}_bytes` }
      const cmd = `${DELTA_PLAN_ENV}=${payload} KOVO_MERGE_BATCH_TIP=${tip} node ${DELTA_CLI} delta-gate-tests`
      const at = { repo: input.repo, tipSha: tip, baseSha: input.baseSha, baseRef: input.baseRef }
      const label = `tree-attestation delta ${short(tip)}`
      const p = await rsg.planOnPoolTip({ ...at, cmd, label })
      return p.kind === 'failed'
        ? { ok: false, reason: `pool_plan_failed:${slug(p.reason)}` }
        : tipDeltaPlanOf(p.value, deltas.length)
    }
    case 'local':
      return inTipWorktree(input, (wt, run) => deltaPlanInCheckout(wt, deltas, run))
    default:
      return assertNever(where)
  }
}

/**
 * Every delta base's plan: tests classified on the host (a protected / kernel-tagged test edit refuses that
 * receipt), then one tip-checkout plan of the surviving deltas (a FULL selection refuses that receipt). Never throws.
 */
export async function deltaGateTests(
  input: TipInput & { bases: readonly DeltaBase[] },
): Promise<DeltaGatePlan> {
  const { git, repo } = input
  const receipts: ReceiptDelta[] = []
  const toPlan: { base: DeltaBase; delta: TipDelta }[] = []
  for (const base of input.bases) {
    const trees = { attested: base.entry.mergedTreeSha, tip: input.tipSha }
    const tests = classifyDeltaTests(git, repo, base.files, trees)
    if (tests.kind === 'full')
      receipts.push({ kind: 'refused', base, reason: selectionMissReason(tests.reason) })
    else toPlan.push({ base, delta: { files: base.files, newKernelTests: tests.newKernelTests } })
  }
  const firstRefusal = receipts.find(r => r.kind === 'refused')
  if (!toPlan.length) return { ok: false, reason: firstRefusal?.reason ?? 'no_delta_base' }
  const plan = await planDeltasInTip(
    input,
    toPlan.map(p => p.delta),
  )
  if (!plan.ok) return plan
  toPlan.forEach(({ base }, i) => {
    const sel = plan.selections[i]!
    receipts.push(
      sel.kind === 'graph'
        ? { kind: 'planned', base, rerun: sel.selectedTests }
        : { kind: 'refused', base, reason: selectionMissReason(sel.reason) },
    )
  })
  const order = new Map(input.bases.map((b, i) => [b, i]))
  receipts.sort((a, b) => order.get(a.base)! - order.get(b.base)!)
  return { ok: true, required: plan.required, receipts }
}

/** `node scripts/lib/pre-enqueue-tree-delta.mts delta-gate-tests`: this checkout's delta plan (`deltaPlanInCheckout`). */
async function cli(argv: readonly string[], env: Env): Promise<void> {
  if (argv[0] !== 'delta-gate-tests' || argv.length !== 1)
    throw new Error('usage: pre-enqueue-tree-delta.mts delta-gate-tests')
  const deltas = decodeDeltas(env[DELTA_PLAN_ENV] ?? '')
  const cwd = process.cwd()
  const { emitTipPlan } = await import('./remote-sharded-gate.mts')
  emitTipPlan(await deltaPlanInCheckout(cwd, deltas, runInCheckout(cwd, process.env)))
}

const entry = process.argv[1]
if (entry && existsSync(entry) && import.meta.url === pathToFileURL(realpathSync(entry)).href) {
  cli(process.argv.slice(2), process.env).catch((err: unknown) => {
    process.stderr.write(`pre-enqueue-tree-delta: ${(err as Error)?.message ?? err}\n`)
    process.exitCode = 2
  })
}
