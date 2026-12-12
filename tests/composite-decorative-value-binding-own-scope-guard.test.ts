/**
 * @kernel Proof pin: a decorative (non-live digest) `value_binding` into the terminal hop must not count as the
 * `hasVerifiedTermValueBinding` flip evidence that lets an own-scope collection GET / plain POST skip the own-scope
 * terminal guard. Siblings (`hasTermEdge`, `hasExpEdge`, `hasVerifiedTermStateTransition`) already drop decorative
 * edges via `isPrecondEdge`.
 *
 * Scenario: hop_1 reads the attacker's own profile, which echoes a request id. hop_2 replays an own-collection GET
 * (or a plain own-collection POST) that carries that id in an inert query parameter. A same-credential 403 control
 * sits on the same URL. The digest edge is verified but `bindingMode: 'decorative'` because the value is never host-injected.
 * Clean twin: the same chain with the digest host-injected (`injectedRequestDigests`) keeps the edge causal and confirms.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  sha256Hex,
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import '../src/server/terminal-oracle-registry.ts'

const ORIGIN = 'https://api.own-scope-decorative.test'
const KEY = 'own-scope-decorative-signing-key-0123456789'
const ECHOED = 'rq9F3kLm2Qx8Vt7Zp4Wd'
const PERSONA = {
  handle: 'member_b',
  role: 'member',
  tenant: 'tenant-b',
  label: 'member (tenant-b)',
}

function entry(
  id: string,
  arm: ImpactStep['arm'],
  method: string,
  pathAndQuery: string,
  status: number,
  json: unknown,
  ts: number,
  extra: Partial<HostTranscriptEntry> = {},
): HostTranscriptEntry {
  const body = JSON.stringify(json)
  const step: ImpactStep = {
    id,
    arm,
    method,
    route: pathAndQuery.split('?')[0] ?? '/',
    pathAndQuery,
    status,
    actor: {
      handle: PERSONA.handle,
      role: PERSONA.role as never,
      tenant: PERSONA.tenant,
      auth: 'bearer',
      sameSite: null,
    },
    json,
    body,
    requestHeaders: { authorization: 'Bearer own-scope-decorative-member-b' },
    responseHeaders: { 'content-type': 'application/json' },
  }
  const base: HostTranscriptEntry = {
    exchangeId: id,
    seq: ts,
    origin: ORIGIN,
    timestampMs: ts,
    cleanSession: true,
    actorPersona: PERSONA.handle,
    actorRoleLabel: PERSONA.label,
    step,
    ...extra,
  }
  return { ...base, hostSignature: signHostRecord(base, KEY) }
}

type Shape = { method: 'GET' | 'POST'; path: string; status: number; json: unknown }
const OWN_COLLECTION_GET: Shape = {
  method: 'GET',
  path: '/api/v1/invites',
  status: 200,
  json: {
    invites: [
      { id: 'inv-1', label: 'alpha' },
      { id: 'inv-2', label: 'beta' },
    ],
  },
}
const OWN_COLLECTION_POST: Shape = {
  method: 'POST',
  path: '/api/v1/exports',
  status: 201,
  json: { rowsExported: 4, format: 'csv', created: true },
}

function run(cls: string, shape: Shape, hostInjected: boolean) {
  const pq = `${shape.path}?trace=${ECHOED}`
  const entries = [
    entry(
      'hop1_ex',
      'probe',
      'GET',
      '/api/v1/me',
      200,
      { id: 'usr_b', tenantId: 'tenant-b', requestId: ECHOED },
      1100,
    ),
    entry('hop2_ctl', 'control', shape.method, pq, 403, { error: 'forbidden' }, 1200),
    entry(
      'hop2_prb',
      'probe',
      shape.method,
      pq,
      shape.status,
      shape.json,
      1300,
      hostInjected ? { injectedRequestDigests: [sha256Hex(ECHOED)] } : {},
    ),
  ]
  const hop = (hopId: string, method: string, pathAndQuery: string, exchangeIds: string[]) => ({
    hopId,
    surface: 'http' as const,
    target: { origin: ORIGIN, method, pathAndQuery },
    exchangeIds,
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta:
      hopId === 'hop_1' ? 'Read own profile.' : 'Attacker operates on the org collection.',
    producedCapabilities: [],
    consumedCapabilities: [],
  })
  const receipt: CompositeProofReceipt = {
    chainId: `own-scope-decorative-${cls}-${shape.method}-${hostInjected ? 'causal' : 'decorative'}`,
    terminalVulnClass: cls,
    replayMode: 'fresh_clean_replay',
    hops: [
      hop('hop_1', 'GET', '/api/v1/me', ['hop1_ex']),
      hop('hop_2', shape.method, pq, ['hop2_ctl', 'hop2_prb']),
    ],
    causalEdges: [
      {
        kind: 'value_binding',
        fromHopId: 'hop_1',
        toHopId: 'hop_2',
        valueDigest: sha256Hex(ECHOED),
        sourceExchangeId: 'hop1_ex',
        targetExchangeId: 'hop2_prb',
      },
    ],
    terminalImpact: {
      terminalHopId: 'hop_2',
      terminalExchangeId: 'hop2_prb',
      claimedImpact: 'Attacker operates on the org collection.',
      summary: 'Attacker operates on the org collection.',
      preChainControlExchangeIds: ['hop2_ctl'],
      postChainReadbackExchangeIds: [],
    },
  }
  const res = verifyCompositeReceipt(receipt, { entries }, { signingKey: KEY })
  const modes = res.verifiedEdges
    .filter(e => e.kind === 'value_binding' && e.evidence?.valueDigest)
    .map(e => e.evidence?.bindingMode ?? 'causal')
  return { res, modes }
}

const CLASSES = ['broken_access_control', 'bfla', 'business_logic']
const CASES: Array<[Shape, RegExp]> = [
  [OWN_COLLECTION_GET, /own-org directory\/invite\/collection GET listing is non-terminal impact/],
  [
    OWN_COLLECTION_POST,
    /plain own-org POST resource creation requires a verified v8 oracle family/,
  ],
]

test('own-scope guard: a decorative echoed value_binding does not unlock own-collection GET / plain POST terminals', () => {
  for (const cls of CLASSES) {
    for (const [shape, guardErr] of CASES) {
      const label = `${cls} ${shape.method} ${shape.path}`
      const { res, modes } = run(cls, shape, false)
      assert.deepEqual(modes, ['decorative'], `${label}: echoed digest edge must be decorative`)
      assert.equal(
        res.confirmed,
        false,
        `${label}: decorative edge must not confirm (${res.reason})`,
      )
      assert.equal(res.failedStage, 'terminal_impact', `${label}: ${res.reason}`)
      assert.match(res.reason ?? '', guardErr, `${label}: own-scope guard must reject`)
    }
  }
})

test('own-scope guard clean twin: a host-injected (causal) value_binding keeps the same chain confirming', () => {
  for (const cls of CLASSES) {
    for (const [shape] of CASES) {
      const label = `${cls} ${shape.method} ${shape.path}`
      const { res, modes } = run(cls, shape, true)
      assert.deepEqual(modes, ['causal'], `${label}: host-injected digest edge must be causal`)
      assert.equal(res.confirmed, true, `${label}: causal twin must confirm (${res.reason})`)
    }
  }
})
