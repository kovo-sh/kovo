/**
 * A stored script that ran in another principal's browser is no access-control claim, so when its viewer gained access to
 * the page says nothing about it (<5s, no Chromium). The round is the real `CodingProveHost` and kernel; the run's flips
 * are the real `authorityFlipReader` over recorded wire rows, and the lead goes through the real review intake.
 *   - TP: a viewer answered 403, then 2xx on the page's family before the round keeps its stored-execution review;
 *   - controls: the same run without the flip is reviewed, a change of the round's own state still excludes the lead, and
 *     the same flip still pollutes an access-control claim on the same exchanges.
 */
import assert from 'node:assert/strict'
import { before, describe, test } from 'node:test'
import { storedLeadOf } from '../src/server/verify/leads/stored-lead-projection.ts'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import {
  authorityFlipReader,
  NO_RUN_AUTHORITY,
  PERSONA_AUTHORITY_CHANGED,
  statePollutionOf,
  type RunAuthority,
} from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { settleWitnessEffect } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { selectUnifiedReviewCandidates } from '../src/server/verify/policy-corroboration/unified-intake.ts'
import { factScopeOf } from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import {
  kisOracleIdentityOf,
  type KernelInputSnapshotV1,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'
import { wireSummariesOf } from './helpers/run-wire-summaries.ts'
import { sealed, select, settledRound, type RoundShape } from './helpers/stored-execution-round.ts'

const PEERS: RoundShape = { writer: { privilege: 'admin' }, viewer: { privilege: 'admin' } }
const EARLIER_POST = '/posts/7'

describe('a run-level authority flip of the viewer beside a sealed stored execution', () => {
  let snapshot: KernelInputSnapshotV1
  let lead: StoredVerificationLead

  before(async () => {
    const { request } = await settledRound(PEERS)
    assert.ok(request.family === 'browser_exec')
    snapshot = await sealed(request, PEERS)
    const [opened] = select(snapshot).leads
    assert.ok(opened, 'the round opens a lead')
    lead = storedLeadOf('run', opened)
  })

  /** The run's record: the viewer's two answers on an earlier post around the writer's write, then the round itself. */
  const runWhereViewerWasFirst = (status: 200 | 403): RunAuthority => {
    const origin = snapshot.facts[0]!.origin
    const row = (
      id: string,
      personaHandle: string,
      method: string,
      path: string,
      code: number,
    ) => ({
      ...{ id, origin, method, pathAndQuery: path, personaHandle, status: code },
      forkId: 'canonical',
    })
    const rows = wireSummariesOf([
      row('early-1', 'viewer', 'GET', EARLIER_POST, status),
      row('early-2', 'writer', 'PATCH', '/settings/site', 200),
      row('early-3', 'viewer', 'GET', EARLIER_POST, 200),
      ...snapshot.facts.map(f =>
        row(f.exchangeId, f.actorPersona ?? '', f.method, f.path, f.status),
      ),
    ])
    return { ...NO_RUN_AUTHORITY, flips: authorityFlipReader(rows) }
  }

  const intakeOf = (s: KernelInputSnapshotV1, authority: RunAuthority): string => {
    const [intake] = selectUnifiedReviewCandidates(
      {
        leads: [lead],
        witnessesOf: l => leadWitnessesOf([leadWitness(l, s)]),
        settledChoices: new Map(),
        observedDenialsOf: () => [],
        authority,
        effects: WIRE_ONLY,
        secrets: [],
        source: NO_SOURCE_FACTS,
      },
      hostDrawOf({ kind: 'seeded', seed: 1 }),
    )
    assert.ok(intake)
    return intake.kind === 'excluded' ? `excluded:${intake.reason}` : intake.kind
  }

  test('control: with no flip on the record the stored execution is reviewed', () => {
    assert.equal(factScopeOf(kisOracleIdentityOf(snapshot)), 'not_access_control')
    assert.equal(intakeOf(snapshot, runWhereViewerWasFirst(200)), 'review')
  })

  test('TP: the viewer gaining access to the page family leaves the stored execution reviewable', () => {
    const run = runWhereViewerWasFirst(403)
    const { wire, pollution } = settleWitnessEffect(snapshot, WIRE_ONLY, run)
    assert.deepEqual(
      {
        pollution: pollution?.code ?? null,
        wire: wire.kind === 'refused' ? wire.reason : wire.kind,
        intake: intakeOf(snapshot, run),
      },
      { pollution: null, wire: 'live_effect', intake: 'review' },
    )
  })

  test('CLEAN: a change of the state under test still excludes the stored execution', () => {
    const { verdict } = snapshot
    const reason = `${verdict.reason} (premise:intervening_mutation)`
    const polluted = { ...snapshot, verdict: { ...verdict, reason } } as KernelInputSnapshotV1
    assert.equal(intakeOf(polluted, runWhereViewerWasFirst(200)), 'excluded:state_pollution')
  })

  test('CLEAN: the same flip still pollutes an access-control claim on the same exchanges', () => {
    const { causal: _, ...rest } = snapshot
    const access = { ...rest, oracle: 'access_control' } as KernelInputSnapshotV1
    assert.equal(factScopeOf(kisOracleIdentityOf(access)), 'access_control')
    const codeOf = (run: RunAuthority) => statePollutionOf(access, run)?.code ?? null
    assert.equal(codeOf(runWhereViewerWasFirst(200)), null)
    assert.equal(codeOf(runWhereViewerWasFirst(403)), PERSONA_AUTHORITY_CHANGED)
  })
})
