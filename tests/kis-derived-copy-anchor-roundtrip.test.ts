/**
 * KIS capture / hydrate of a `derived_copy` tenancy snapshot keeps its victim seed exchange.
 *
 * `assessDerivedCopy` binds O_b off `victimSetupExchange`, but the capture codec wrote `claims.anchor` from
 * `beforeReadExchange` for every mode but `read` / `secondary_fk_write` (and hydrated it back there), so every recorded
 * `derived_copy` snapshot replayed as `missing_victim_setup_exchange` whatever the live verdict was. Capture and
 * hydrate now share one mode predicate: the derived-copy seed round-trips and the replay reproduces the live verdict;
 * a write snapshot still anchors on its before-readback.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import {
  captureTenancyCanarySnapshot,
  hydrateTenancyCanaryInput,
  type KernelInputSnapshotV1,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4459'
const CANARY = 'kovo_tc_7c1e9a3b5d2f4086b1a3c5e7d9f01357'
const JSON_HDR = { 'content-type': 'application/json' }
const OWNER = { persona: 'principal_b', tenant: 'tenant-b', auth: 'Bearer seed-b' }
const PROBER = { persona: 'principal_a', tenant: 'tenant-a', auth: 'Bearer seed-a' }

function ex(
  id: string,
  seq: number,
  actor: typeof OWNER,
  method: string,
  path: string,
  body: unknown,
  requestBody?: unknown,
): TenancyCanaryExchange {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    requestHeaders: {
      authorization: actor.auth,
      ...(requestBody === undefined ? {} : JSON_HDR),
    },
    ...(requestBody === undefined ? {} : { requestBody: JSON.stringify(requestBody) }),
    status: 200,
    responseHeaders: JSON_HDR,
    responseBody: JSON.stringify(body),
    responseJson: body,
    actorPersona: actor.persona,
    actorTenant: actor.tenant,
    actorRole: 'member',
  }
}

const setup = ex(
  'setup',
  1,
  OWNER,
  'POST',
  '/api/docs',
  { id: 'doc-b', body: CANARY },
  { body: CANARY },
)
const base = ex('base', 2, PROBER, 'GET', '/api/docs', { items: [] })
const probe = ex('probe', 3, PROBER, 'POST', '/api/docs/doc-b/clone', { id: 'doc-a', body: CANARY })
const after = ex('after', 4, PROBER, 'GET', '/api/docs/doc-a', { id: 'doc-a', body: CANARY })
const ledger = [
  {
    canary: CANARY,
    ownerPersona: OWNER.persona,
    ownerTenant: OWNER.tenant,
    purpose: 'victim_seed' as const,
    mintedInExchangeId: 'setup',
  },
]

function derivedCopy(): TenancyCanaryInput {
  return {
    mode: 'derived_copy',
    victimCanary: CANARY,
    hostMintLedger: ledger,
    victimSetupExchange: setup,
    attackerBaselineExchange: base,
    probeExchange: probe,
    afterReadExchange: after,
    controlExchanges: [],
    anonExchanges: [],
    transcript: [setup, base, probe, after],
    priorRunGrants: [],
  }
}

function roundTrip(input: TenancyCanaryInput) {
  const verdict = judgeRecordedTenancy(input)
  const parsed = parseKernelInputSnapshot(
    JSON.stringify(captureTenancyCanarySnapshot(input, verdict)),
  )
  assert.ok(parsed, 'the captured capsule parses')
  return { verdict, parsed }
}

test('derived_copy: the victim seed exchange round-trips and the replay reproduces the live verdict', () => {
  const { verdict, parsed } = roundTrip(derivedCopy())
  assert.notEqual(
    verdict.rejectedBy,
    'missing_victim_setup_exchange',
    'the live input carries its seed',
  )
  assert.equal(parsed.claims.anchor, 'setup')
  const hydrated = hydrateTenancyCanaryInput(parsed)
  assert.equal(hydrated.victimSetupExchange?.exchangeId, 'setup')
  assert.equal(hydrated.beforeReadExchange, undefined)
  const replay = evaluateSnapshot(parsed)
  assert.ok(replay)
  assert.deepEqual(
    { confirmed: replay.confirmed, rejectedBy: replay.rejectedBy },
    { confirmed: verdict.confirmed, rejectedBy: verdict.rejectedBy },
  )
})

test('derived_copy: a pre-fix capsule (anchor dropped) still replays fail-closed as missing_victim_setup_exchange', () => {
  const { parsed } = roundTrip(derivedCopy())
  const legacy: KernelInputSnapshotV1 = { ...parsed, claims: { ...parsed.claims, anchor: null } }
  assert.equal(evaluateSnapshot(legacy)?.rejectedBy, 'missing_victim_setup_exchange')
})

test('write: the before-readback stays the anchor (never hydrated as a victim seed)', () => {
  const before = ex('before', 2, OWNER, 'GET', '/api/docs/doc-b', { id: 'doc-b', body: CANARY })
  const input: TenancyCanaryInput = {
    mode: 'write',
    victimCanary: CANARY,
    hostMintLedger: ledger,
    beforeReadExchange: before,
    probeExchange: ex(
      'probe',
      3,
      PROBER,
      'PATCH',
      '/api/docs/doc-b',
      { id: 'doc-b' },
      { title: 'x' },
    ),
    afterReadExchange: ex('after', 4, OWNER, 'GET', '/api/docs/doc-b', {
      id: 'doc-b',
      body: CANARY,
    }),
    controlExchanges: [],
    anonExchanges: [],
    transcript: [before],
    priorRunGrants: [],
  }
  const { parsed } = roundTrip(input)
  assert.equal(parsed.claims.anchor, 'before')
  const hydrated = hydrateTenancyCanaryInput(parsed)
  assert.equal(hydrated.beforeReadExchange?.exchangeId, 'before')
  assert.equal(hydrated.victimSetupExchange, undefined)
})
