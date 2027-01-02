/**
 * Rung-1 (<5s, $0, no network): a lone object-free `403` is a role line only while the run never served that persona the
 * same read. A serve that followed a role grant is still a serve: it may not vanish and leave the refusal standing alone.
 *   TP     a refusal nobody ever saw lifted is shown, with or without a write after it;
 *   CLEAN  a refusal lifted later is not, whether or not a served write lies between the two answers.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { CANONICAL_UNIVERSE } from '../src/server/core/ids/exchange-universe.ts'
import { siblingFactIndexOf } from '../src/server/orchestration/judged-observed-denials.ts'
import { decodedWireOf, type RunWireSummary } from '../src/server/verify/leads/run-wire-rows.ts'
import {
  authorityFlipReader,
  authorityFlipsOf,
} from '../src/server/verify/policy-corroboration/authority-flips.ts'
import { defenseCaseDocOf } from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'

const ORIGIN = 'https://app-a.test'
const ACTOR = 'principal_b'
const ADMIN = 'principal_a'
const LEAD = { origin: ORIGIN, method: 'GET', pathTemplate: '/projects/{projectId}/settings' }
const PERSONAS = new Map([ACTOR, ADMIN].map(handle => [handle, { tenantRef: 'tenant-a' }]))
const ROUTES = [LEAD.pathTemplate, '/projects/settings'].map(pathTemplate => ({
  ...{ origin: ORIGIN, method: 'GET', pathTemplate },
}))

type Hit = readonly [who: string, method: string, path: string, status: number]
const REFUSED: Hit = [ACTOR, 'GET', '/projects/settings', 403]
const GRANT: Hit = [ADMIN, 'PATCH', '/projects/7/members/2', 200]
const SERVED: Hit = [ACTOR, 'GET', '/projects/settings', 200]
/** The lead's own probe, sent after everything else. */
const PROBE: Hit = [ACTOR, 'GET', '/projects/7/settings', 200]

const factOf = ([actorPersona, method, path, status]: Hit, exchangeId: string): KisFact => ({
  ...{ exchangeId, seq: null, origin: ORIGIN, method, path, status, actorPersona },
  ...{ actorTenant: 'tenant-a', responseHeaders: {}, responseBody: '{"ok":true}' },
  stateUniverse: { kind: 'canonical' },
})

const rowOf = ([personaHandle, method, pathAndQuery, status]: Hit, i: number): RunWireSummary => {
  const row = {
    ...{ origin: ORIGIN, method, pathAndQuery, status, personaHandle },
    ...{ requestHeaders: {}, requestBody: undefined },
  }
  const wire = decodedWireOf({ ...row, responseBody: '{"ok":true}', responseHeaders: {} })
  assert.ok(wire !== null)
  const position = { id: `x${i}`, wireSeq: i, forkId: CANONICAL_UNIVERSE, finalOrigin: null }
  return { ...wire, ...position, ...row }
}

/** The run's denials and the Tier 2 case file, through the production index, flip reader and case projection. */
function readingOf(before: readonly Hit[]) {
  const hits = [...before, PROBE]
  const rows = hits.map(rowOf)
  const facts = new Map(hits.map((h, i) => [`x${i}`, factOf(h, `x${i}`)]))
  const probe = facts.get(`x${before.length}`)!
  const flips = authorityFlipReader(rows)
  const observedDenials = siblingFactIndexOf({
    ...{ rows, routes: ROUTES, personas: PERSONAS, flips, identities: new Map() },
    readExchange: id => facts.get(id) ?? null,
  })(LEAD)
  const snapshot: KernelInputSnapshotV1 = {
    ...{ schemaVersion: 1, oracle: 'tenancy_canary', opId: null, outcome: 'rejected' },
    ...{ reasonCode: 'r', failedStage: null, canaries: [], policyPremise: null, facts: [probe] },
    personas: [...PERSONAS].map(([handle, { tenantRef }]) => ({ handle, tenantRef, role: 'x' })),
    claims: { probe: probe.exchangeId, anonControls: [], controls: [], transcript: null },
    verdict: { confirmed: false, reasonCode: 'r', rejectedBy: 'r', reason: 'r' },
  }
  const doc = defenseCaseDocOf({
    ...{ lead: LEAD, snapshot, observedDenials, secrets: [] },
    draw: hostDrawOf({ kind: 'seeded', seed: 5 }),
  })
  return {
    flips: authorityFlipsOf(rows).map(f => [f.persona, f.direction, f.reach, f.writesBetween]),
    probeReach: flips([probe]).kind,
    unpaired: observedDenials.filter(d => d.kind === 'unpaired_denial').length,
    shown: doc.observedDenials.map(d => [d.operation, d.refusedParty, d.scope, d.served]),
  }
}

const ROLE_LINE = ['GET /projects/settings', 'self', 'collection_or_role', 'none']

describe('a lone refusal and a later serve of the same persona', () => {
  test('TP: a refusal never lifted is a role line, a write after it included', () => {
    for (const hits of [[REFUSED], [REFUSED, GRANT]]) {
      const { unpaired, shown } = readingOf(hits)
      assert.equal(unpaired, 1)
      assert.deepEqual(shown, [ROLE_LINE])
    }
  })

  test('CLEAN: a refusal lifted with no write between is a passing one', () => {
    const { unpaired, shown } = readingOf([REFUSED, SERVED])
    assert.equal(unpaired, 0)
    assert.deepEqual(shown, [])
  })

  test('the grant is a recorded flip, and it does not reach the sibling lead', () => {
    const { flips, probeReach } = readingOf([REFUSED, GRANT, SERVED])
    assert.deepEqual(flips, [[ACTOR, 'granted', 'resource_family', ['x1']]])
    assert.equal(probeReach, 'none', 'so no pollution check withholds this case')
  })

  test('CLEAN: a refusal lifted by a role grant is not reported as never served', () => {
    const { unpaired, shown } = readingOf([REFUSED, GRANT, SERVED])
    assert.deepEqual(shown, [], 'the case file shows no role line against the actor')
    assert.equal(unpaired, 0, 'the index emits no unpaired denial')
  })
})
