/**
 * Formatting a finished branch for a host without a formatter: one pool node runs the pass a worker runs after its job
 * (pool-oxfmt-node.mts, `main`'s copy, in a checkout of the branch tip) and answers with its commit as a git pack
 * (pool-op.mts). The host needs no checkout. It takes only the tree of that commit, and only when the commit sits
 * directly on the asked tip and edits nothing but regular files the pass formats among those the branch changed (a list the
 * host makes itself). It then commits that tree under its own name and message and moves the branch.
 *
 * No node, a lost transport or an off-contract answer is `no_verdict`: never "clean", never the branch's fault.
 */
import { spawnSync } from 'node:child_process'
import type { AutofixPlan } from './enqueue-autofix.mts'
import { moveFormattedBranch } from './formatted-branch-move.mts'
import type { PreGateOxfmtResult } from './kovo-dispatch-results.mjs'
import { KERNEL_REVIEW_CHILD_TIMEOUT_MS } from './merge-train-kernel-review.mts'
import { isEligible } from './oxfmt-eligible.mts'
import { type PoolOpAnswer, type PoolOpPorts, poolOpPorts, runPoolOp } from './pool-op.mts'
import { isFormattedMarkdown } from './pre-gate-markdown-fmt.mts'
import { FORMATTER_NO_VERDICT } from './pre-gate-oxfmt-sha.mts'

type Env = Record<string, string | undefined>
type Git = (cwd: string, args: string[]) => { code: number; stdout: string }

const NODE_SCRIPT = 'scripts/lib/pool-oxfmt-node.mts'
const SHA_RE = /^[0-9a-f]{40}$/

/** The two passes: the pre-gate one (code + Markdown) and the enqueue autofix (code, under its own bot commit). */
export type FormatPass = 'pre-gate' | 'enqueue-autofix'
export interface FormatQuestion {
  readonly pass: FormatPass
  readonly stream: string
  readonly base: string
}
/** The formatting commit a pass left on the tip, and the pack (base64) of what it adds to the tip. */
export interface PackedCommit {
  readonly sha: string
  readonly pack: string
}
/** What a node answers; `commit: null` = the pass changed nothing. */
export type FormatAnswer =
  | { readonly commit: PackedCommit | null; readonly result: PreGateOxfmtResult }
  | { readonly commit: PackedCommit | null; readonly plan: AutofixPlan }

interface BranchFormat {
  readonly repoRoot: string
  readonly branch: string
  /** The branch tip to format, and the commit its changed files are counted from. */
  readonly tip: string
  readonly base: string
  readonly env: Env
  readonly git: Git
  readonly say: (line: string) => void
  /** The identity (`git -c` flags) and message of the formatting commit of `files`. */
  readonly signed: (files: readonly string[]) => CommitSignature
}
export interface CommitSignature {
  readonly ident: readonly string[]
  readonly message: string
}

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null

const FORMATS: Readonly<Record<FormatPass, (path: string) => boolean>> = {
  'pre-gate': path => isEligible(path) || isFormattedMarkdown(path),
  'enqueue-autofix': isEligible,
}
const REGULAR_FILE = ['100644', '100755']

interface TakenCommit {
  readonly sha: string
  readonly files: readonly string[]
}
/**
 * The host's own commit of an answered formatting `commit`, and the files it edits; null when the answered one does not sit
 * directly on `i.tip` or does anything but edit regular files that `base...tip` changed and `pass` formats.
 */
function takeCommit(i: BranchFormat, pass: FormatPass, commit: unknown): TakenCommit | null {
  if (!isRecord(commit)) return null
  const { sha, pack } = commit
  if (typeof sha !== 'string' || !SHA_RE.test(sha) || typeof pack !== 'string') return null
  const unpack = spawnSync('git', ['-C', i.repoRoot, 'unpack-objects', '-q', '--strict'], {
    env: i.env,
    input: Buffer.from(pack, 'base64'),
  })
  if (unpack.status !== 0) return null
  const read = (...args: string[]): string | null => {
    const r = i.git(i.repoRoot, args)
    return r.code === 0 ? r.stdout : null
  }
  if (read('rev-list', '--parents', '-n', '1', sha)?.trim() !== `${sha} ${i.tip}`) return null
  const range = `${i.base}...${i.tip}`
  const changed = read('diff', '--name-only', '-z', '--no-renames', '--diff-filter=d', range)
  const raw = read('diff-tree', '-r', '-z', '--raw', '--no-renames', i.tip, sha)
  if (changed === null || raw === null) return null
  const mayEdit = new Set(changed.split('\0').filter(FORMATS[pass]))
  // `:<old mode> <new mode> <old blob> <new blob> <status>` NUL `<path>` NUL
  const fields = raw.split('\0').filter(f => f.trim())
  if (fields.length === 0 || fields.length % 2 !== 0) return null
  const edits = fields.every((field, n) => {
    if (n % 2 === 1) return mayEdit.has(field)
    const [from = '', to, , , status] = field.trim().slice(1).split(' ')
    return status === 'M' && from === to && REGULAR_FILE.includes(from)
  })
  if (!edits) return null
  const files = fields.filter((_, n) => n % 2 === 1)
  const { ident, message } = i.signed(files)
  const own = read(...ident, 'commit-tree', `${sha}^{tree}`, '-p', i.tip, '-m', message)?.trim()
  return own && SHA_RE.test(own) ? { sha: own, files } : null
}

/** Ask one pool node for `pass` on `i.tip`; `here` is the same pass on a host that is not parked. */
function formatBranch<O>(
  pass: FormatPass,
  i: BranchFormat & { readonly here: () => O },
  decode: (answer: Record<string, unknown>) => O | null,
  ports: PoolOpPorts,
): PoolOpAnswer<O> {
  return runPoolOp<O>(
    {
      label: `oxfmt-${pass}`,
      script: NODE_SCRIPT,
      input: { pass, stream: i.branch, base: i.base } satisfies FormatQuestion,
      repo: i.repoRoot,
      tree: { commit: i.tip },
      refs: [i.base],
      waitForCapacity: true,
      timeoutMs: KERNEL_REVIEW_CHILD_TIMEOUT_MS,
      here: i.here,
      decode: v => (isRecord(v) ? decode(v) : null),
    },
    ports,
  )
}

/** The enqueue autofix's plan of `i.tip` (enqueue-autofix.mts moves the branch): `i.here`, or a pool node's. */
export function planAutofixWithTools<P>(
  i: BranchFormat & { readonly here: () => P },
): PoolOpAnswer<P | AutofixPlan> {
  const decode = ({ plan, commit }: Record<string, unknown>): AutofixPlan | null => {
    if (!isRecord(plan)) return null
    if (plan.kind === 'stopped')
      return typeof plan.reason === 'string' ? { kind: 'stopped', reason: plan.reason } : null
    if (plan.kind !== 'planned') return null
    if (commit === null) return plan.commit === null ? { kind: 'planned', commit, files: [] } : null
    const taken = takeCommit(i, 'enqueue-autofix', commit)
    return taken && { kind: 'planned', commit: taken.sha, files: [...taken.files] }
  }
  const ports = { ...poolOpPorts(i.env), say: i.say }
  return formatBranch<P | AutofixPlan>('enqueue-autofix', i, decode, ports)
}

type PreGateAnswer = { readonly result: PreGateOxfmtResult; readonly commit: string | null }

/** `runPreGateOxfmtAll` for a branch of `i.repoRoot`, the branch moved to the formatting commit. */
export function preGateOxfmtOnPool(
  i: Omit<BranchFormat, 'tip'> & { readonly here: () => PreGateOxfmtResult },
  ports: PoolOpPorts = { ...poolOpPorts(i.env), say: i.say },
): PreGateOxfmtResult & { readonly files: readonly string[]; readonly legacy: number } {
  const failed = (reason: string, legacy = 0) => ({ fixed: false, reason, files: [], legacy })
  const shaOf = (ref: string): string | null => {
    const r = i.git(i.repoRoot, ['rev-parse', '--verify', '--quiet', `${ref}^{commit}`])
    return r.code === 0 && r.stdout ? r.stdout.trim() : null
  }
  const tip = shaOf(`refs/heads/${i.branch}`)
  if (!tip) return failed('no-head')
  const base = shaOf(i.base)
  if (!base) return failed('check-error')
  const at = { ...i, tip, base }
  const decode = ({ result, commit }: Record<string, unknown>): PreGateAnswer | null => {
    if (!isRecord(result) || typeof result.fixed !== 'boolean') return null
    const { fixed, reason, legacy = 0 } = result
    if (!Number.isSafeInteger(legacy)) return null
    if (reason !== null && typeof reason !== 'string') return null
    // Fixed exactly when a commit came with it, and "not fixed" always says why.
    if (fixed !== (commit !== null) || fixed !== (reason === null)) return null
    const said = { fixed, reason, legacy: legacy as number }
    if (commit === null) return { result: { ...said, files: [] }, commit }
    const taken = takeCommit(at, 'pre-gate', commit)
    return taken && { result: { ...said, files: taken.files }, commit: taken.sha }
  }
  const here = (): PreGateAnswer => ({ result: i.here(), commit: null })
  const run = formatBranch('pre-gate', { ...at, here }, decode, ports)
  if (run.kind === 'no_verdict') {
    i.say(`PRE_GATE_OXFMT_NO_VERDICT branch=${i.branch} reason=${JSON.stringify(run.reason)}`)
    return failed(FORMATTER_NO_VERDICT)
  }
  const { commit, result } = run.value
  const legacy = result.legacy ?? 0
  if (!commit) return { ...result, files: result.files ?? [], legacy }
  const refused = moveFormattedBranch({ ...i, tag: 'PRE_GATE_OXFMT' }, tip, commit)
  return refused ? failed(refused, legacy) : { ...result, files: result.files ?? [], legacy }
}
