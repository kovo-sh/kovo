/**
 * @kernel R3-05 review pin for C63-W1E composite-receipt split (`composite-receipt-4.ts::verifyAttackerProvenance`).
 *
 * `tokenDigestExIds` exempts a mid-chain persona switch from `actor_continuity` only for a live (non-decorative)
 * `value_binding` edge bound to an unambiguous single token-named query parameter:
 *   1. Decorative digest edge (`?token=<pre-existing-id>`) MUST reject with `attacker_provenance / actor_continuity`.
 *   2. Double leading `?` (`??token=<live-tok>`, wire key `"?token"`) MUST reject with `actor_continuity`.
 *   3. Ambiguous duplicate query key (`?token=decoy&token=<live-tok>`) MUST reject with `actor_continuity`.
 *   3b. pmr-3e50e5f4c9d6: a malformed `%` escape anywhere in the query (`?token=<live-tok>&next=%zz`) leaves the plane
 *      unreadable (a server may read any token), so it MUST reject with `actor_continuity`.
 *   4. Clean twin: live host-injected single `?token=<live-tok>` MUST continue to confirm.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import '../src/server/terminal-oracle-registry.ts'
import {
  sha256Hex,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'

const ORIGIN = 'https://app.c63-w1e-review.test'
const TOKEN = 'tok_live_9876543210abcdef'
const TOKEN_DIGEST = sha256Hex(TOKEN)
const BASE_TS = 1_700_000_000_000

const MEMBER_A = { handle: 'member_a', role: 'member' as const, tenant: 'tenant-a' }
const HELPER_A = { handle: 'helper_a', role: 'member' as const, tenant: 'tenant-a' }

function makeEntry(
  exchangeId: string,
  arm: 'control' | 'probe',
  method: string,
  status: number,
  pathAndQuery: string,
  actor: typeof MEMBER_A,
  json: Record<string, unknown>,
  timestampMs: number,
  extra: Partial<HostTranscriptEntry> = {},
): HostTranscriptEntry {
  return {
    exchangeId,
    origin: ORIGIN,
    timestampMs,
    actorPersona: actor.handle,
    actorRoleLabel: `${actor.role} (${actor.tenant})`,
    actorTenant: actor.tenant,
    actorPrivilege: actor.role,
    step: {
      id: exchangeId,
      arm,
      method,
      route: pathAndQuery.split('?')[0] ?? '/',
      pathAndQuery,
      status,
      json,
      body: JSON.stringify(json),
      responseHeaders: { 'content-type': 'application/json' },
      actor: {
        handle: actor.handle,
        role: actor.role,
        tenant: actor.tenant,
        auth: 'bearer',
        sameSite: null,
      },
    },
    ...extra,
  }
}

function runActorSwapTokenQuery(opts: { query: string; hostInjected: boolean; ctlQuery?: string }) {
  const ctlPath = opts.hostInjected
    ? `/api/v1/projects/prj_99912345/settings${opts.ctlQuery ?? ''}`
    : `/api/v1/projects/prj_99912345/settings${opts.query}`
  const ctl = makeEntry(
    'ctl',
    'control',
    'PATCH',
    403,
    ctlPath,
    HELPER_A,
    { error: 'forbidden' },
    BASE_TS + 100,
    { entityId: 'prj_99912345' },
  )
  const h1 = makeEntry(
    'h1',
    'probe',
    'POST',
    200,
    '/api/v1/projects/share',
    MEMBER_A,
    { shareToken: TOKEN, tenantId: 'tenant-a' },
    BASE_TS + 200,
    { entityId: 'prj_99912345' },
  )
  const h2 = makeEntry(
    'h2',
    'probe',
    'PATCH',
    200,
    `/api/v1/projects/prj_99912345/settings${opts.query}`,
    HELPER_A,
    { id: 'prj_99912345', visibility: 'public' },
    BASE_TS + 300,
    {
      entityId: 'prj_99912345',
      ...(opts.hostInjected ? { injectedRequestDigests: [TOKEN_DIGEST] } : {}),
    },
  )
  const receipt: CompositeProofReceipt = {
    chainId: `c63-w1e-tok-query-${opts.hostInjected ? 'live' : 'decorative'}`,
    terminalVulnClass: 'broken_access_control',
    hops: [
      {
        hopId: 'hop_1',
        surface: 'http',
        target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/v1/projects/share' },
        exchangeIds: ['h1'],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: 'Mint share token',
        producedCapabilities: [],
        consumedCapabilities: [],
        entityId: 'prj_99912345',
      },
      {
        hopId: 'hop_2',
        surface: 'http',
        target: {
          origin: ORIGIN,
          method: 'PATCH',
          pathAndQuery: `/api/v1/projects/prj_99912345/settings${opts.query}`,
        },
        exchangeIds: ['h2'],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: 'Modify project settings',
        producedCapabilities: [],
        consumedCapabilities: [],
        entityId: 'prj_99912345',
      },
    ],
    causalEdges: [
      {
        kind: 'value_binding',
        fromHopId: 'hop_1',
        toHopId: 'hop_2',
        valueDigest: TOKEN_DIGEST,
        sourceExchangeId: 'h1',
        targetExchangeId: 'h2',
      },
    ],
    terminalImpact: {
      terminalHopId: 'hop_2',
      terminalExchangeId: 'h2',
      summary: 'Modified project settings via share token',
      claimedImpact: 'Modified project settings via share token',
      preChainControlExchangeIds: ['ctl'],
      postChainReadbackExchangeIds: [],
    },
    replayMode: 'fresh_clean_replay',
  }
  return verifyCompositeReceipt(
    receipt,
    { entries: [ctl, h1, h2] },
    {
      attackerPersonas: ['member_a', 'helper_a'],
      personaRoleLabels: {
        member_a: 'member (tenant-a)',
        helper_a: 'member (tenant-a)',
      },
    },
  )
}

test('@kernel R3-05 C63-W1E: decorative / double-? / dup-key / malformed-escape token queries reject; live twin confirms', () => {
  const decorative = runActorSwapTokenQuery({ query: `?token=${TOKEN}`, hostInjected: false })
  assert.equal(decorative.confirmed, false, decorative.reason)
  assert.equal(decorative.failedStage, 'attacker_provenance')
  assert.equal(decorative.rejectedBy, 'actor_continuity', decorative.reason)
  assert.equal(decorative.verifiedEdges[0]?.evidence?.bindingMode, 'decorative')

  const doubleQuestion = runActorSwapTokenQuery({ query: `??token=${TOKEN}`, hostInjected: true })
  assert.equal(doubleQuestion.confirmed, false, doubleQuestion.reason)
  assert.equal(doubleQuestion.failedStage, 'attacker_provenance')
  assert.equal(doubleQuestion.rejectedBy, 'actor_continuity', doubleQuestion.reason)

  const duplicateKey = runActorSwapTokenQuery({
    query: `?token=decoy_99999999&token=${TOKEN}`,
    hostInjected: true,
  })
  assert.equal(duplicateKey.confirmed, false, duplicateKey.reason)
  assert.equal(duplicateKey.failedStage, 'attacker_provenance')
  assert.equal(duplicateKey.rejectedBy, 'actor_continuity', duplicateKey.reason)

  for (const prefix of ['??', '???']) {
    const doubleQDup = runActorSwapTokenQuery({
      query: `${prefix}token=decoy_99999999&token=${TOKEN}`,
      hostInjected: true,
      ctlQuery: `${prefix}token=decoy_99999999`,
    })
    assert.equal(doubleQDup.confirmed, false, doubleQDup.reason)
    assert.equal(doubleQDup.failedStage, 'attacker_provenance')
    assert.equal(doubleQDup.rejectedBy, 'actor_continuity', doubleQDup.reason)
  }

  for (const junk of ['next=%zz', 'next=%E0%A4']) {
    for (const query of [`?token=${TOKEN}&${junk}`, `?${junk}&token=${TOKEN}`]) {
      const malformed = runActorSwapTokenQuery({ query, hostInjected: true, ctlQuery: `?${junk}` })
      assert.equal(malformed.confirmed, false, malformed.reason)
      assert.equal(malformed.failedStage, 'attacker_provenance')
      assert.equal(malformed.rejectedBy, 'actor_continuity', malformed.reason)
    }
  }

  const cleanTwin = runActorSwapTokenQuery({ query: `?token=${TOKEN}`, hostInjected: true })
  assert.equal(cleanTwin.confirmed, true, cleanTwin.reason)
})
