/**
 * Fix-forward chain breaker (R305-FLOOD-HOLISTIC-FIX d; AGENTS.md "Systemic fixes over point patches", rule 6). A P0
 * blamed on the landing of another P0's fix-forward (`agents/fix-p0-<predecessor>`, post-merge-p0-brief.mts
 * `p0ChainOf`) is a chain link. The first link on a file still gets one point patch (with the brief's chain section);
 * at chain depth >= 2 on the SAME file the dispatcher stops patching: it files ONE structural coord-backlog ticket per
 * chain root + file and withholds auto-own for every later link under that ticket (post-merge-p0-deferral.mts
 * `deferP0`). The P0 stays open (release cuts stay blocked) until the structural fix closes it.
 */
import { createHash } from 'node:crypto'
import { join } from 'node:path'
import { type BacklogInput, BACKLOG_FILENAME, addItem, mutateBacklog } from './coord-backlog.mts'
import { p0ChainOf } from './post-merge-p0-brief.mts'
import { type P0DeferRule, matchP0DeferRule } from './post-merge-p0-defer-rules.mts'
import { type FoldedFinding } from './post-merge-review-ledger.mts'

/** The chain depth that turns the next point patch into one structural ticket (rule 6: a second patch escalates). */
const STRUCTURAL_CHAIN_DEPTH = 2

/** A P0's fix-forward chain restricted to its own file: `links` predecessors, oldest (`root`) last. */
type SameFileChain = { readonly depth: number; readonly root: string }

/** Walk the predecessors of `f` through the ledger while they sit on `f.file` (a cycle or a gap ends the walk). */
function sameFileChain(
  f: Pick<FoldedFinding, 'id' | 'file' | 'branch'>,
  findings: readonly FoldedFinding[],
): SameFileChain {
  const seen = new Set([f.id])
  let cur: Pick<FoldedFinding, 'branch'> = f
  let root = f.id
  for (;;) {
    const id = p0ChainOf(cur, findings)?.predecessorId
    const prev = id ? findings.find(x => x.id === id) : undefined
    if (!prev || prev.file !== f.file || seen.has(prev.id)) break
    seen.add(prev.id)
    root = prev.id
    cur = prev
  }
  return { depth: seen.size - 1, root }
}

const ticketId = (root: string, file: string): string =>
  `p0-chain-${createHash('sha256').update(`${root}\0${file}`).digest('hex').slice(0, 16)}`

/**
 * The structural deferral rule for `f` when its same-file chain is at least STRUCTURAL_CHAIN_DEPTH deep, else null.
 * Files (or reuses) ONE p0 / interrupt systemic coord-backlog ticket per chain root + file; a ticket closed while the
 * chain still grows is re-filed as `-r<n>` beside it.
 */
function p0ChainBreakRule(
  f: Pick<FoldedFinding, 'id' | 'file' | 'branch'>,
  findings: readonly FoldedFinding[],
  { stateDir, now }: { stateDir: string; now: string },
): P0DeferRule | null {
  const chain = sameFileChain(f, findings)
  if (chain.depth < STRUCTURAL_CHAIN_DEPTH) return null
  const stem = ticketId(chain.root, f.file)
  const reason =
    `fix-forward chain depth ${chain.depth} on ${f.file} (root ${chain.root}): one structural fix, ` +
    'no further point patch'
  const input: BacklogInput = {
    source: 'post-merge-p0-chain-breaker',
    track: 'systemic',
    priority: 'p0',
    urgency: 'interrupt',
    files: [f.file],
    summary:
      `Structural fix: ${chain.depth + 1} chained post-merge P0 fix-forwards on ${f.file} (root ${chain.root}, ` +
      `latest ${f.id}). Name the shared state machine or contract every link touched and make its illegal state ` +
      'unrepresentable (AGENTS.md systemic-fix rules 6 and 8); land with one Fixes-post-merge trailer per open link. ' +
      'Needs reviewer sign-off.',
    ref: `post-merge-p0-chain:${chain.root}:${f.file}`,
    allowKernel: true,
  }
  const ticket = mutateBacklog(join(stateDir, BACKLOG_FILENAME), items => {
    const mine = items.filter(i => i.id === stem || i.id.startsWith(`${stem}-r`))
    const open = mine.find(i => i.status !== 'done')
    if (open) return { items: null, result: open.id }
    const id = mine.length ? `${stem}-r${mine.length + 1}` : stem
    const added = addItem(items, { ...input, id }, now)
    return { items: added.items, result: added.item.id }
  })
  return { ticket, pathPrefixes: [f.file], reason, untilMs: null }
}

/**
 * The deferral that withholds auto-own for one open P0 (`dispatchOpenP0s`): an operator rule from
 * `post-merge-p0-defer.json` covering its file wins; else the structural chain-breaker rule; else null (dispatch).
 */
export function p0DeferRuleFor(
  rules: readonly P0DeferRule[],
  f: Pick<FoldedFinding, 'id' | 'file' | 'branch'>,
  findings: readonly FoldedFinding[],
  { stateDir, nowMs }: { stateDir: string; nowMs: number },
): P0DeferRule | null {
  const now = new Date(nowMs).toISOString()
  return matchP0DeferRule(rules, f.file, nowMs) ?? p0ChainBreakRule(f, findings, { stateDir, now })
}
