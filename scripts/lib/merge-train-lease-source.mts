/**
 * Who a merge-train ticket lease belongs to (QA bug-hunts c0b301515, f13de8358). A landing lease reaches
 * `enqueueBranch` (merge-train-queue-store.mts) only as a `LeaseSource`:
 *   - `owner`: the owner's enqueue lease (a leased `--dag` node, a re-merge carrying the recorded ticket lease). Stored
 *     as `ticket.lease`: it fences the owner's moved heads, re-enqueues and re-merges.
 *   - `derived`: the orphan sweep's repair scope for an unleased ticket (merge-train-orphan-derived-lease.mts), derived
 *     from the branch diff at `fromSha`. Stored only as `ticket.derivedLease` (and only on a same-head enqueue of
 *     `fromSha`), never as `lease`: the owner's next push is never fenced by a repair's scope.
 * There is no plain-array lease at that boundary: a bare `string[]` (or a separate `allowLedgers`) throws, so a writer
 * can never leave the kind implicit. The derived kind rides the orphan repair's `--dag` manifest as the node's
 * `leaseOrigin: { kind: 'derived', fromSha }` (absent = `owner`, the hand-written DAG default) into the plan job, and
 * `nodeTicketFacts` (kovo-dispatch-dag-lease.mjs) turns it back into the typed source.
 *
 * Legacy queue state: tickets saved before 0a648f0fa may hold a derived lease in `lease` with `leaseSource: 'derived'`.
 * `migrateLegacyDerivedLeases` (run by merge-train-queue-store.mts `readQueue`) moves it to `derivedLease` (idempotent).
 */

export interface LeaseGlobs {
  readonly globs: readonly string[]
  readonly allowLedgers: boolean
}
export type OwnerLeaseSource = LeaseGlobs & { readonly kind: 'owner' }
export type DerivedLeaseSource = LeaseGlobs & { readonly kind: 'derived'; readonly fromSha: string }
export type LeaseSource = OwnerLeaseSource | DerivedLeaseSource

/** A DAG node's lease origin (`leaseOrigin` key): who the node's `lease` globs belong to. */
export type LeaseOrigin =
  | { readonly kind: 'owner' }
  | { readonly kind: 'derived'; readonly fromSha: string }

export const OWNER_LEASE_ORIGIN: LeaseOrigin = Object.freeze({ kind: 'owner' })
const SHA_RE = /^[0-9a-f]{40}$/

function assertNever(x: never): never {
  throw new Error(`unknown lease kind ${JSON.stringify(x)}`)
}

const validGlobs = (g: unknown): g is readonly string[] =>
  Array.isArray(g) && g.length > 0 && g.every(x => typeof x === 'string' && x.trim() !== '')

/**
 * `enqueueBranch`'s `ticket.lease` as a typed source (null / undefined = none declared). Anything but an `owner` /
 * `derived` source with non-empty globs and a boolean `allowLedgers` throws (never dropped, never guessed).
 */
export function ticketLeaseSource(raw: unknown): LeaseSource | null {
  if (raw === undefined || raw === null) return null
  const fail = (why: string): never => {
    throw new Error(`enqueueBranch: lease ${why} (got ${JSON.stringify(raw)})`)
  }
  if (typeof raw !== 'object' || Array.isArray(raw))
    return fail("must be a { kind: 'owner' | 'derived', globs, allowLedgers } lease source")
  const l = raw as { kind?: unknown; globs?: unknown; allowLedgers?: unknown; fromSha?: unknown }
  if (!validGlobs(l.globs)) return fail('globs must be a non-empty array of glob strings')
  if (typeof l.allowLedgers !== 'boolean') return fail('allowLedgers must be a boolean')
  const base = { globs: [...l.globs], allowLedgers: l.allowLedgers }
  if (l.kind === 'owner') return { kind: 'owner', ...base }
  if (l.kind === 'derived') {
    if (typeof l.fromSha !== 'string' || !SHA_RE.test(l.fromSha))
      return fail('of kind derived needs a 40-hex fromSha')
    return { kind: 'derived', ...base, fromSha: l.fromSha }
  }
  return fail("kind must be 'owner' or 'derived'")
}

/** A DAG node's `leaseOrigin` (absent = owner); malformed throws `UsageError`. */
export function parseLeaseOrigin(
  raw: unknown,
  where: string,
  UsageError: new (message: string) => Error = Error,
): LeaseOrigin {
  if (raw === undefined) return OWNER_LEASE_ORIGIN
  const o = raw as { kind?: unknown; fromSha?: unknown } | null
  if (o?.kind === 'owner' && Object.keys(o).length === 1) return OWNER_LEASE_ORIGIN
  if (
    o?.kind === 'derived' &&
    typeof o.fromSha === 'string' &&
    SHA_RE.test(o.fromSha) &&
    Object.keys(o).length === 2
  )
    return { kind: 'derived', fromSha: o.fromSha }
  throw new UsageError(
    `${where}: leaseOrigin must be { "kind": "owner" } or { "kind": "derived", "fromSha": "<40-hex>" }`,
  )
}

/** The typed source of a lease: `origin` + its globs + effective `allowLedgers`. */
export function leaseSourceOf(origin: LeaseOrigin, lease: LeaseGlobs): LeaseSource {
  const base = { globs: [...lease.globs], allowLedgers: lease.allowLedgers }
  switch (origin.kind) {
    case 'owner':
      return { kind: 'owner', ...base }
    case 'derived':
      return { kind: 'derived', ...base, fromSha: origin.fromSha }
    default:
      return assertNever(origin)
  }
}

/** The DAG `leaseOrigin` a source rides a `--dag` manifest as (inverse of `leaseSourceOf`). */
export function leaseOriginOf(source: LeaseSource): LeaseOrigin {
  switch (source.kind) {
    case 'owner':
      return OWNER_LEASE_ORIGIN
    case 'derived':
      return { kind: 'derived', fromSha: source.fromSha }
    default:
      return assertNever(source)
  }
}

/** The persisted ticket fields this module owns. */
interface LeasedTicket {
  sha: string
  lease?: LeaseGlobs | null
  derivedLease?: LeaseGlobs & { readonly sha: string }
  leaseSource?: unknown
}

/**
 * `enqueueBranch`'s lease upsert onto the branch's current ticket `cur` (null = new ticket) at `sha`: returns the
 * ticket's `lease` (an owner source replaces it, anything else keeps the recorded one) and retires / records
 * `cur.derivedLease`: an owner source or a new head retires it; a derived source records it only on a same-head
 * enqueue of the sha it was derived at while the ticket records no owner lease (a new head is re-derived per sha).
 */
export function upsertTicketLease(
  cur: LeasedTicket | null,
  sha: string,
  source: LeaseSource | null,
): LeaseGlobs | null {
  const owner =
    source?.kind === 'owner'
      ? { globs: [...source.globs], allowLedgers: source.allowLedgers }
      : null
  const lease = owner ?? cur?.lease ?? null
  if (!cur) return lease
  if (owner || cur.sha !== sha) delete cur.derivedLease
  if (source?.kind === 'derived' && cur.sha === sha && source.fromSha === sha && lease === null)
    cur.derivedLease = { sha, globs: [...source.globs], allowLedgers: source.allowLedgers }
  return lease
}

/**
 * Move a pre-0a648f0fa derived lease (`leaseSource: 'derived'`, stored in `lease`) to `derivedLease` and leave the
 * owner's `lease` null. Idempotent (the `leaseSource` marker is dropped); returns how many tickets it converted.
 */
export function migrateLegacyDerivedLeases(entries: readonly LeasedTicket[]): number {
  let converted = 0
  for (const e of entries) {
    if (e.leaseSource === undefined) continue
    if (e.leaseSource === 'derived') {
      const l = e.lease
      if (
        e.derivedLease === undefined &&
        l &&
        validGlobs(l.globs) &&
        typeof l.allowLedgers === 'boolean'
      )
        e.derivedLease = { sha: e.sha, globs: [...l.globs], allowLedgers: l.allowLedgers }
      e.lease = null // never the owner's: an unreadable legacy record stays unleased (the sweep re-derives)
      converted++
    }
    delete e.leaseSource
  }
  return converted
}
