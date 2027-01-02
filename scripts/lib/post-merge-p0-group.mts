/**
 * One fix-forward stream per shared P0 root (post-merge-p0-dispatch.mts). Open P0s that share a non-empty file
 * (whatever review found them: five P0s from different merges on one file once spawned five colliding fix bots), or
 * from ONE review whose edges name the same function (an edge endpoint of one finding equal to an edge endpoint or a
 * backticked code reference in the other's proof), or that are kernel P0s of one review and one branch
 * (post-merge-p0-kernel.mts), are one root: one `fix-p0-<lead>` stream fixes all of them, so
 * parallel streams never rewrite the same lines (2026-12-12 rv-b631b21957-363d8bebd5: two pairs hit
 * CONFLICT_DEFERRED x3).
 *
 * Deterministic: connected components over the given findings, components and members in input order. Lead = the
 * lowest id that already owns its own stream (a non-error owner record on `fix-p0-<id>`), else the lowest id; any
 * other member that already owns its own stream stays standalone (no live stream is orphaned). Fails closed: a
 * finding without a non-empty `file` is never grouped, and one without a non-empty `reviewId` never by edge.
 */
import {
  type FoldedFinding,
  type FoldedGroup,
  type FoldedOwner,
} from './post-merge-review-ledger.mts'
import { type P0DispatchOutcome } from './post-merge-p0-outcome.mts'
import { p0IdOfStream } from './post-merge-p0-superseded.mts'
import { type SameKernelBranch } from './post-merge-p0-kernel.mts'

export type GroupableP0 = Pick<
  FoldedFinding,
  'id' | 'reviewId' | 'file' | 'branch' | 'edge' | 'proof'
>
export interface P0Group<F extends GroupableP0> {
  lead: F
  /** Findings folded into the lead's stream (never the lead itself); empty = a standalone dispatch. */
  members: F[]
}

const IDENT_RE = /[A-Za-z_$][\w$]*/g
const CODE_SPAN_RE = /`([^`\n]+)`/g
const lastIdent = (text: string): string | null => text.match(IDENT_RE)?.at(-1) ?? null
const nonEmpty = (v: unknown): v is string => typeof v === 'string' && v.trim() !== ''

/** Function names an edge (`caller -> callee`, `file.ts:fn()`) names: the last identifier of each endpoint. */
export function edgeFunctions(edge: string | null): Set<string> {
  const out = new Set<string>()
  for (const end of (edge ?? '').split('->')) {
    const name = lastIdent(end)
    if (name) out.add(name)
  }
  return out
}

/** Code references in a proof: the last identifier of each backticked span. */
function proofFunctions(proof: string): Set<string> {
  const out = new Set<string>()
  for (const m of (proof ?? '').matchAll(CODE_SPAN_RE)) {
    const name = lastIdent(m[1]!)
    if (name) out.add(name)
  }
  return out
}

const groupable = (f: GroupableP0): boolean => nonEmpty(f.reviewId) && nonEmpty(f.file)
const intersects = (a: ReadonlySet<string>, b: ReadonlySet<string>): boolean =>
  [...a].some(x => b.has(x))

/**
 * Same root: the same non-empty file (any review), OR the same review AND an edge function of one is an edge/proof
 * function of the other, OR kernel P0s of one review and one branch (`sameKernelBranch`).
 */
export function sameP0Root(
  a: GroupableP0,
  b: GroupableP0,
  sameKernelBranch: SameKernelBranch,
): boolean {
  if (nonEmpty(a.file) && a.file === b.file) return true
  if (!groupable(a) || !groupable(b) || a.reviewId !== b.reviewId) return false
  if (sameKernelBranch(a, b)) return true
  const [ea, eb] = [edgeFunctions(a.edge), edgeFunctions(b.edge)]
  return (
    intersects(ea, eb) ||
    intersects(ea, proofFunctions(b.proof)) ||
    intersects(eb, proofFunctions(a.proof))
  )
}

const ownsOwnStream = (id: string, owners: ReadonlyMap<string, FoldedOwner>): boolean => {
  const o = owners.get(id)
  return !!o && p0IdOfStream(o.stream) === id && o.state !== 'error' // first or widened attempt
}

/** Partition `findings` into dispatch groups (see the module doc). Pure. */
export function groupP0s<F extends GroupableP0>(
  findings: readonly F[],
  owners: ReadonlyMap<string, FoldedOwner>,
  sameKernelBranch: SameKernelBranch,
): Array<P0Group<F>> {
  const parent = findings.map((_, i) => i)
  const root = (i: number): number => (parent[i] === i ? i : (parent[i] = root(parent[i]!)))
  for (let i = 0; i < findings.length; i++)
    for (let j = i + 1; j < findings.length; j++)
      if (sameP0Root(findings[i]!, findings[j]!, sameKernelBranch)) parent[root(j)] = root(i)
  const components = new Map<number, F[]>()
  findings.forEach((f, i) => {
    const r = root(i)
    components.set(r, [...(components.get(r) ?? []), f])
  })
  const out: Array<P0Group<F>> = []
  for (const comp of components.values()) {
    const byId = [...comp].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))
    const lead = byId.find(f => ownsOwnStream(f.id, owners)) ?? byId[0]!
    const rest = comp.filter(f => f !== lead)
    out.push({ lead, members: rest.filter(f => !ownsOwnStream(f.id, owners)) })
    for (const f of rest) if (ownsOwnStream(f.id, owners)) out.push({ lead: f, members: [] })
  }
  return out
}

/** What a fix-forward for one P0 undoes: the blamed landing its `Revert-of:` trailer names (post-merge-p0-brief.mts). */
export type FixTargetP0 = Pick<FoldedFinding, 'file' | 'base' | 'head' | 'branch'>

/**
 * The same `Revert-of:` landing: the same landed range blamed on the same branch (`p0LandingOf` derives the trailer
 * from exactly these fields). Fails closed: an empty range is never the same landing.
 */
export function sameRevertTarget(a: FixTargetP0, b: FixTargetP0): boolean {
  return (
    nonEmpty(a.base) &&
    nonEmpty(a.head) &&
    a.base === b.base &&
    a.head === b.head &&
    (a.branch ?? '') === (b.branch ?? '')
  )
}

/**
 * PMR fix-forward dispatch dedup: the lead pid a group member folds into, else null (dispatched on its own).
 *   - the lead was dispatched this pass: its brief named every member;
 *   - a prior `p0_grouped` row still binds the member to this lead's current dispatch (`groupBoundToLead`);
 *   - the lead's fix-forward is already live (`owned`) and undoes the same `Revert-of:` landing on the same file, or
 *     both are kernel P0s of one review and one branch (`kernelSibling`):
 *     a second concurrent `fix-p0-*` worker would only rewrite the same lines on a conflicting branch, so the
 *     member's id folds behind the live worker (released for its own dispatch once the lead closes without it).
 * Other disjoint files or a different `Revert-of:` landing keep parallel dispatch. Pure.
 */
export function foldLeadPid(
  led: P0DispatchOutcome,
  lead: FixTargetP0 & { readonly id: string },
  member: FixTargetP0,
  bound: FoldedGroup | null,
  kernelSibling: boolean,
): number | null {
  if (led.status === 'dispatched') return led.pid
  if (bound?.lead === lead.id && bound.leadPid !== null) return bound.leadPid
  const overlap = kernelSibling || (nonEmpty(lead.file) && lead.file === member.file)
  return led.status === 'owned' && overlap && sameRevertTarget(lead, member) ? led.pid : null
}
