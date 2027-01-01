/**
 * The one effect the wire credits to a probe whose method or status says it changed nothing (a `GET`, or a write answered
 * `404` / `500`): another principal's object is gone. Pure over the sealed facts: any doubt is `null`.
 *
 *   - `db_row`: the capsule's own DB bracket shows a counterparty's row deleted across the probe (`dbRowDeletionOf`). A row
 *     that only changed is none: a safe read may count its views;
 *   - `http_readback`: a counterparty's view of the object the probe names turned from served to `404` / `410`, with no other
 *     write in between, no read that disagrees and no other exchange that may have deleted it (`isRivalOf`). So is the one
 *     entry of a counterparty's list that holds an id the probe names, gone from a list two quiet reads before the probe
 *     showed the same (`vanishedEntryOf`).
 *
 * Only an access-control claim on state has such an effect; every other claim keeps its refusal.
 */
import { isDeepStrictEqual } from 'node:util'
import type { SealedEffectWitness } from '../../core/ports/sealed-effect-witness.ts'
import { foldStatus, outcomeIsOk } from '../../protocol/wire-outcome.ts'
import { routeEffectPlaneOf } from '../coding-prove/prove-oracle-routing.ts'
import { wireAuthDenialOf } from '../coding-prove/support/wire-reading.ts'
import {
  kisOracleIdentityOf,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../replay/kernel-input-snapshot.ts'
import { collectionChangeOf, emptiesList, vanishedEntryOf } from './collection-delta.ts'
import { dbRowDeletionOf } from './db-row-effect.ts'
import { ranOnForeignFork } from './fork-universe-scope.ts'
import {
  actedObjectOf,
  flipped,
  isGone,
  isStateRead,
  pathIdsOf,
  probedIdsOf,
  quietViewsOf,
  readWindowsOf,
  servedStateOf,
  showsCounterpartyState,
  stateLeavesOf,
  type ReadWindow,
} from './readback-delta.ts'
import { factScopeOf } from './verdict-facts-shared.ts'
import { isSameOperation, outcomeExchangeOf, probeReachOf, type ProbeReach } from './wire-facts.ts'

type StateDelta = Extract<SealedEffectWitness, { kind: 'state_delta' }>

const isServed = (f: KisFact): boolean => outcomeIsOk(foldStatus(f.status))

/** `read` shows the object the probe names: by its address, by an id it sent, or by the same path ids of one stated object. */
function namesObjectOf(
  snapshot: KernelInputSnapshotV1,
  read: KisFact,
  probe: KisFact,
  reach: ProbeReach,
): boolean {
  if (actedObjectOf(snapshot, read, probe, 'stated') !== 'unnamed') return true
  const ids = pathIdsOf(read)
  return ids.length > 0 && isDeepStrictEqual(ids, pathIdsOf(probe)) && reach.statedObject(read)
}

/**
 * Another exchange of the window that may have deleted the object as well as the probe. A status acquits none here, as it
 * does not acquit the probe: only an authentication or authorization denial does. A read (`isStateRead`: a `POST` the host
 * attested counts) is one only on the probe's own operation: the owner's own `GET /items/7/remove`.
 */
function isRivalOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  reach: ProbeReach,
): (f: KisFact) => boolean {
  return f =>
    f !== probe &&
    f.origin === probe.origin &&
    !ranOnForeignFork(f, [probe]) &&
    wireAuthDenialOf(outcomeExchangeOf(f)).kind !== 'denied' &&
    (!isStateRead(snapshot, f) || isSameOperation(f, probe, snapshot.opId)) &&
    reach.object(f)
}

/** Nothing but the probe explains why the object of `window` is gone. */
function isProbeAlone(
  snapshot: KernelInputSnapshotV1,
  { befores, before, after, precedes }: ReadWindow,
  isRival: (f: KisFact) => boolean,
): boolean {
  // A read of the probe's own operation may itself have used the object up, unless an earlier one left it served.
  if (isRival(before) && !befores.some(f => precedes(f, before) && isServed(f))) return false
  return !snapshot.facts.some(
    f => f !== before && f !== after && !precedes(f, before) && !precedes(after, f) && isRival(f),
  )
}

/** What the reads of `window` show the probe deleted, by the names of its leaves; `[]`: nothing. */
function goneStateOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  window: ReadWindow,
  reach: ProbeReach,
): readonly string[] {
  const { before } = window
  if (flipped(window, isServed, isGone))
    return namesObjectOf(snapshot, before, probe, reach)
      ? servedStateOf(before, stateLeavesOf(before))
      : []
  const views = quietViewsOf(snapshot, probe, window)
  if (views === null) return []
  const change = collectionChangeOf(views.was, views.now)
  // An error served as an empty list looks the same, and a view that drifts cannot tell it apart.
  if (!views.isExact && emptiesList(change)) return []
  return vanishedEntryOf(change, probedIdsOf(probe))
}

/** A readback predicate, when supplied, selects HTTP witnesses only and qualifies their reader. */
export function counterpartyDeletionOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  readbackOnly?: (before: KisFact, after: KisFact) => boolean,
): StateDelta | null {
  const oracle = kisOracleIdentityOf(snapshot)
  if (factScopeOf(oracle) !== 'access_control' || routeEffectPlaneOf(oracle) !== 'state')
    return null
  const { exchangeId: probeExchangeId } = probe
  const row = readbackOnly === undefined ? dbRowDeletionOf(snapshot) : null
  if (row?.kind === 'db_row_mutation' && row.probeExchangeId === probeExchangeId)
    return { kind: 'state_delta', probeExchangeId, plane: row.plane, changed: row.changedColumns }
  const reach = probeReachOf(snapshot, probe)
  const isRival = isRivalOf(snapshot, probe, reach)
  for (const window of readWindowsOf(snapshot, probe)) {
    const { before, after } = window
    if (!(readbackOnly?.(before, after) ?? showsCounterpartyState(snapshot, before, probe)))
      continue
    const [first, ...rest] = goneStateOf(snapshot, probe, window, reach)
    if (first !== undefined && isProbeAlone(snapshot, window, isRival))
      return {
        kind: 'state_delta',
        probeExchangeId,
        plane: 'http_readback',
        changed: [first, ...rest],
      }
  }
  return null
}
