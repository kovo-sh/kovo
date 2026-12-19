/**
 * Fresh-object clean-anchor re-anchor (`reanchorFreshTenancyObject`) grant eligibility, rung 1: a cited run-wide grant
 * makes a claim eligible only when it addresses the victim id `oldId` (custodied by the round's `adoptRecordedValue` on
 * the create) in the SAME route-template slot the probe / `beforeRead` address it. A short parent / FK id on another
 * collection, the same id under another parent, a query / body scalar, or a response body merely naming the value
 * never makes a grant object-scoped (fail closed: the veto stands, 0 FP).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { citationOf } from '../src/server/kernel/support/kernel-citations.ts'
import type { HostExchangeFact } from '../src/server/host-fact-log.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import {
  reanchorFreshTenancyObject,
  type FreshReanchorClaim,
} from '../src/server/verify/coding-prove/prove-fresh-object-reanchor.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'

const ORIGIN = 'https://app.example.test'
const VICTIM_PLAIN = 'kovo_tc_victim'

const roundExchange = (
  exchangeId: string,
  seq: number,
  actorPersona: string,
  path: string,
  over: Partial<RecordedProveExchange> = {},
): RecordedProveExchange =>
  ({
    exchangeId,
    seq,
    origin: ORIGIN,
    method: 'GET',
    path,
    pathAndQuery: path,
    query: {},
    rawRequestUrl: `${ORIGIN}${path}`,
    rawRequestHeaders: {},
    requestHeaders: {},
    requestBody: undefined,
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{}',
    actorPersona,
    actorTenant: actorPersona === 'owner' ? 't-a' : 't-b',
    actorRole: null,
    credentialFingerprint: null,
    usedHandles: [],
    ...over,
  }) as RecordedProveExchange

const CREATE = roundExchange('ex-create', 1, 'owner', '/items', {
  method: 'POST',
  requestBody: `{"name":"${VICTIM_PLAIN}"}`,
  responseBody: `{"id":1,"name":"${VICTIM_PLAIN}"}`,
  usedHandles: ['h-victim'],
})
const OWNER_READ = roundExchange('ex-read', 2, 'owner', '/items/1')

/**
 * A rejected read claim cited a run-wide grant fact; `probePath` never addressing item 1 makes an ELIGIBLE grant stop
 * at `probe_not_object_addressed` (no hop sent), so the grant check's verdict is read off the ineligible reason.
 */
async function citedGrantVerdict(grant: Partial<HostExchangeFact>, probePath: string) {
  const counters: string[] = []
  const fact = {
    method: 'GET',
    pathAndQuery: '/',
    rawRequestBody: null,
    rawResponseBody: null,
    ...grant,
  }
  const core = {
    onCounter: (n: string) => counters.push(n),
    evidence: {
      kind: 'recorded',
      factLog: { getExchange: (id: string) => (id === 'fact-grant' ? fact : undefined) },
    },
  } as unknown as ProveHostCore
  const probe = roundExchange('ex-probe', 3, 'attacker', probePath)
  const state = {
    exchanges: [CREATE, OWNER_READ, probe],
    canaries: [],
    seq: 4,
    bindings: newProveRoundBindings({}),
  } as unknown as RoundState
  // The victim id's custody source: the round's ONE `adoptRecordedValue` on the create.
  state.bindings.adopted.push({ value: '1', exchangeId: 'ex-create', pointer: '/id' })
  const claim: FreshReanchorClaim = {
    mode: 'read',
    probe,
    victimMint: {
      handle: 'h-victim',
      kind: 'victimCanary',
      plaintext: VICTIM_PLAIN,
      mintedInExchangeId: 'ex-create',
    },
    victimSetup: CREATE,
    beforeRead: OWNER_READ,
    mutationMint: undefined,
    citations: citationOf('grant', 'fact-grant', 'run_wide'),
  }
  const outcome = await reanchorFreshTenancyObject(
    core,
    state,
    claim,
    { kind: 'enabled', usedPlaintexts: new Set() },
    () => assert.fail('no sub-round settles'),
  )
  assert.equal(state.exchanges.length, 3, 'no hop is sent')
  return outcome
}

describe('re-anchor grant eligibility: the route-template slot alone (rung 1)', () => {
  const ineligible = (reason: string) => ({ kind: 'ineligible', reason })
  const OFF_TARGET = '/items/other'
  const cases: readonly [string, Partial<HostExchangeFact>, string][] = [
    [
      'an owner share of /items/1 (same slot)',
      { method: 'POST', pathAndQuery: '/items/1/share' },
      'probe_not_object_addressed',
    ],
    [
      'a parent / FK id on /clients/1/documents',
      { method: 'POST', pathAndQuery: '/clients/1/documents' },
      'grant_not_object_scoped',
    ],
    [
      'the same id under another parent (/archive/items/1)',
      { method: 'POST', pathAndQuery: '/archive/items/1' },
      'grant_not_object_scoped',
    ],
    [
      'a query value ?client=1',
      { method: 'POST', pathAndQuery: '/items/export?client=1' },
      'grant_not_object_scoped',
    ],
    [
      'a request body scalar {"clientId":1}',
      { method: 'POST', pathAndQuery: '/shares', rawRequestBody: '{"clientId":1}' },
      'grant_not_object_scoped',
    ],
    [
      'a GET listing naming 1 in its response body',
      { pathAndQuery: '/index', rawResponseBody: '{"rows":[{"id":1}]}' },
      'grant_not_object_scoped',
    ],
    [
      'a GET naming a bare "page": 1',
      { pathAndQuery: '/stats', rawResponseBody: '{"page":1,"total":0}' },
      'grant_not_object_scoped',
    ],
    [
      'a GET naming 1 under another key path ("owner": {"rank": 1})',
      { pathAndQuery: '/me', rawResponseBody: '{"owner":{"rank":1}}' },
      'grant_not_object_scoped',
    ],
  ]
  for (const [name, grant, reason] of cases) {
    it(`${name} -> ${reason}`, async () => {
      assert.deepEqual(await citedGrantVerdict(grant, OFF_TARGET), ineligible(reason))
    })
  }
})
