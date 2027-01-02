/** What a capsule's earlier grants do to its witness: refuse it, or go to the reviewer as raw exchanges. */
import assert from 'node:assert/strict'
import {
  NO_RUN_AUTHORITY,
  rawEventOf,
  statePollutionOf,
  type PollutionFact,
  type RunAuthority,
  type SuspectedGrantFact,
} from '../../src/server/verify/policy-corroboration/state-pollution.ts'
import { thinWireEffectOf } from '../../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import { WIRE_ONLY } from './review-offer.ts'

/** What refuses the witness, and the ids of the earlier exchanges its reviewer is shown, each `null` when there is none. */
export function grantReadingOf(
  s: KernelInputSnapshotV1,
  run: RunAuthority = NO_RUN_AUTHORITY,
): { readonly refused: PollutionFact | null; readonly shown: SuspectedGrantFact | null } {
  const told: SuspectedGrantFact[] = []
  const onSuspected = (grant: SuspectedGrantFact): void => void told.push(grant)
  const refused = statePollutionOf(s, {
    ...run,
    windowGrants: { kind: 'shown_to_reviewer', onSuspected },
  })
  return { refused, shown: told[0] ?? null }
}

/**
 * What refuses the witness, else what the reviewer is shown, else `null`. The host's own grant scan never refuses, so a
 * fact with the code `SEALED_GRANT_BEFORE_PROBE` is always one that is shown.
 */
export function grantFactOf(
  s: KernelInputSnapshotV1,
  run: RunAuthority = NO_RUN_AUTHORITY,
): PollutionFact | SuspectedGrantFact | null {
  const { refused, shown } = grantReadingOf(s, run)
  return refused ?? shown
}

/** The raw events of the grants `shown` names, read from the exchanges `s` sealed; a name `s` lacks fails the test. */
export const shownEventsOf = (
  s: KernelInputSnapshotV1,
  shown: SuspectedGrantFact | null,
): readonly string[] =>
  (shown?.exchangeIds ?? []).map(id => {
    const fact = s.facts.find(f => f.exchangeId === id)
    assert.ok(fact, id)
    return rawEventOf(fact)
  })

/**
 * `s` with a flip it proves by itself: the actor was refused the probe's very request on the state of the probe, then the
 * `grants` of the capsule ran, then the probe was served. What the host proves is refused, never shown.
 */
export function withProvenFlip(
  s: KernelInputSnapshotV1,
  ...grants: readonly [string, ...string[]]
): KernelInputSnapshotV1 {
  const probe = s.facts.find(f => f.exchangeId === s.claims.probe)
  assert.ok(probe)
  const stamped = (f: KisFact, at: number): KisFact => ({ ...f, sentOrder: at, doneOrder: at + 1 })
  const { responseJson: _json, ...request } = probe
  const refused: KisFact = {
    ...request,
    ...{ exchangeId: `${probe.exchangeId}-refused`, status: 403, responseBody: '{}' },
  }
  return {
    ...s,
    facts: [
      stamped(refused, -30),
      ...s.facts.map(f => {
        if (f === probe) return stamped(f, -10)
        return grants.includes(f.exchangeId) ? stamped(f, -20) : f
      }),
    ],
  }
}

/** What the wire alone settles of `s`, and `+shown` when its reviewer is shown an earlier grant beside it. */
export function settledBesideGrants(s: KernelInputSnapshotV1): string {
  const settled = thinWireEffectOf(s, WIRE_ONLY)
  const isAccepted = settled.kind === 'live_effect' && settled.effect.kind === 'accepted_write'
  const live = isAccepted ? 'accepted_write' : settled.kind
  const kind = settled.kind === 'refused' ? settled.reason : live
  return grantReadingOf(s).shown === null ? kind : `${kind}+shown`
}
