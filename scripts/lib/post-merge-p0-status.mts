/**
 * Post-merge P0 `--status` rows (merge-queue-daemon --status, via post-merge-p0-dispatch.mts): per open P0 its age,
 * owner stream, claim state and the reason it is not (yet) owned. A coalesced P0 (post-merge-p0-coalesce.mts) is
 * shown owned by its holder (`claim=coalesced owner=<holder> holder_kind=<kind>`): waiting, never dropped.
 */
import { type OwnerAlive, ownerAlive } from './boot-safe-lock.mts'
import {
  type P0ChainRecord,
  type P0HolderKind,
  foldLedger,
  groupBoundToLead,
  isOpenP0,
  ledgerPath,
  readLedger,
} from './post-merge-review-ledger.mts'
import { isWidenedP0Stream, p0Stream } from './post-merge-p0-superseded.mts'

export interface P0Status {
  id: string
  ruleId: string
  file: string
  line: number | null
  branch: string | null
  ageSec: number
  owner: string | null
  claim:
    | 'unclaimed'
    | 'claimed'
    | 'live'
    | 'dead'
    | 'unowned'
    /** Terminal `p0_needs_owner`: no retry, no re-dispatch until a human owns or closes it. */
    | 'needs_owner'
    | 'deferred'
    | 'stalled'
    | 'coalesced'
  pid: number | null
  lastDispatchError: { reason: string; ts: string } | null
  /** Latest `p0_stalled` (dead claimant, progressed branch outside the merge train), else null. */
  lastStall: { reason: string; ts: string } | null
  /** Structural ticket the P0 is deferred under (latest p0_deferred not superseded by a claim), else null. */
  deferredTicket: string | null
  /** Predecessor P0 of a chained fix-forward (ledgered `p0_chain`), else null. */
  chain: { predecessor: string; predecessorInLedger: boolean } | null
  /** Lead P0 whose stream owns this grouped P0 (ledgered `p0_grouped`); owner/claim/pid are the lead's. */
  groupLead: string | null
  /** Live owner of the P0's file it waits on (ledgered `p0_coalesced`, until its own claim), else null. */
  coalescedBy: { holder: string; holderKind: P0HolderKind } | null
}

/** Per open P0: age, owner stream, claim state, last dispatch error (merge-queue-daemon --status). */
export function collectP0Status(
  stateDir: string,
  { isAlive = ownerAlive, now = Date.now() }: { isAlive?: OwnerAlive; now?: number } = {},
): P0Status[] {
  const { findings, owners, deferrals, chains, groups, coalesced } = foldLedger(
    readLedger(ledgerPath(stateDir)).records,
  )
  return findings.filter(isOpenP0).map(f => {
    const group = groupBoundToLead(groups.get(f.id), owners)
    const o = owners.get(group?.lead ?? f.id)
    const deferred = deferrals.get(f.id)
    const waits = group ? undefined : coalesced.get(f.id)
    const claim: P0Status['claim'] = deferred
      ? 'deferred'
      : waits
        ? 'coalesced'
        : !o
          ? 'unclaimed'
          : o.state === 'error'
            ? 'unowned'
            : o.state === 'needs_owner'
              ? 'needs_owner'
              : o.state === 'stalled'
                ? 'stalled'
                : o.pid !== null && isAlive(o.pid, o.owner)
                  ? o.state === 'dispatched'
                    ? 'live'
                    : 'claimed'
                  : 'dead'
    return {
      id: f.id,
      ruleId: f.ruleId,
      file: f.file,
      line: f.line,
      branch: f.branch,
      ageSec: Math.max(0, Math.round((now - Date.parse(f.ts)) / 1000)),
      owner: group?.stream ?? waits?.holder ?? o?.stream ?? null,
      claim,
      pid: waits ? null : (o?.pid ?? null),
      lastDispatchError: o?.lastError ?? null,
      lastStall: o?.lastStall ?? null,
      deferredTicket: deferred?.ticket ?? null,
      chain: chainOf(chains.get(f.id)),
      groupLead: group?.lead ?? null,
      coalescedBy: waits ? { holder: waits.holder, holderKind: waits.holderKind } : null,
    }
  })
}

const chainOf = (c: Omit<P0ChainRecord, 'kind'> | undefined): P0Status['chain'] =>
  c ? { predecessor: c.predecessor, predecessorInLedger: c.predecessorInLedger } : null
const chainText = (c: P0Status['chain']): string =>
  c ? ` chain=${c.predecessor}${c.predecessorInLedger ? '' : '(not-in-ledger)'}` : ''

/** Text lines for merge-queue-daemon --status. */
export function p0StatusLines(rows: readonly P0Status[]): string[] {
  if (!rows.length) return ['  post_merge_p0:       -']
  return rows.map(
    p =>
      `  post_merge_p0:       ${p.id} ${p.file}:${p.line ?? '-'} age=${Math.round(p.ageSec / 60)}m ` +
      `owner=${p.owner ?? '-'} claim=${p.claim}${p.deferredTicket ? ` ticket=${p.deferredTicket}` : ''}` +
      `${p.coalescedBy ? ` holder_kind=${p.coalescedBy.holderKind}` : ''}` +
      chainText(p.chain) +
      `${p.groupLead ? ` lead=${p.groupLead}` : ''}` +
      `${!p.coalescedBy && p.owner && isWidenedP0Stream(p.owner) ? ` attempts=${p0Stream(p.id)},${p.owner}` : ''}` +
      `${p.lastStall ? ` last_stall=${p.lastStall.ts}:${p.lastStall.reason}` : ''}` +
      `${p.lastDispatchError ? ` last_error=${p.lastDispatchError.reason}` : ''}`,
  )
}
