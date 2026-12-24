/**
 * @kernel QA c60-d04255e722: `verifyCompositeReceipt`'s `multi_hop_chain_incomplete` guard and its terminal gate judge the
 * SAME terminal exchange (`receiptTerminalExchange`: declared `terminalExchangeId`, else the terminal hop's last
 * protocol-succeeding probe). A second resolver (last 2xx probe) let a trailing 2xx semantic-denial probe on the
 * readback's resource family become the guard's terminal, so an undeclared downstream export hop confirmed.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import { isDistinctCrossRouteExportReadback } from '../src/server/kernel/invariants/state-witness.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import '../src/server/terminal-oracle-registry.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const ORIGIN = 'https://app.ctxu.example.test'
const SIGNING_KEY = 'ctxu-terminal-exchange-unification-key-0123456789'
interface ExSpec {
  id: string
  arm?: 'control' | 'probe'
  method?: string
  path: string
  status: number
  json?: unknown
  requestJson?: unknown
  ts: number
}
function entry(x: ExSpec): HostTranscriptEntry {
  const step: ImpactStep = {
    id: x.id,
    arm: x.arm ?? 'probe',
    method: x.method ?? 'GET',
    status: x.status,
    actor: {
      handle: 'member_a',
      role: 'member',
      tenant: 'org_a',
      auth: 'bearer',
      sameSite: null,
    } as ImpactStep['actor'],
    route: x.path.split('?')[0]!,
    pathAndQuery: x.path,
    ...(x.json !== undefined ? { json: x.json, body: JSON.stringify(x.json) } : {}),
    ...(x.requestJson !== undefined ? { requestJson: x.requestJson } : {}),
    requestHeaders: { authorization: 'Bearer ctxu-member_a-token' },
    responseHeaders: { 'content-type': 'application/json' },
  }
  const base: HostTranscriptEntry = {
    exchangeId: x.id,
    origin: ORIGIN,
    step,
    seq: x.ts,
    timestampMs: 1_700_000_000_000 + x.ts,
    actorPersona: 'member_a',
    actorRoleLabel: 'member (org_a)',
    cleanSession: true,
  }
  return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
}
const XFER = '/v1/projects/prj_48213/transfer'
const xferCtl = entry({
  id: 'xfer_ctl',
  arm: 'control',
  method: 'POST',
  path: XFER,
  status: 403,
  json: { error: 'forbidden' },
  requestJson: { targetOrg: 'org_a' },
  ts: 10,
})
const xferPrb = entry({
  id: 'xfer_prb',
  method: 'POST',
  path: XFER,
  status: 200,
  json: {
    id: 'prj_48213',
    previousOrg: 'org_b',
    ownerOrg: 'org_a',
    status: 'transferred',
    repoId: 'repo_77c1',
  },
  requestJson: { targetOrg: 'org_a' },
  ts: 30,
})
const denyPrb = entry({
  id: 'deny_prb',
  method: 'POST',
  path: '/repos/repo_77c1/archive/refresh',
  status: 200,
  json: { error: 'forbidden' },
  requestJson: { ref: 'main' },
  ts: 35,
})
const archRb = entry({
  id: 'arch_rb',
  path: '/repos/repo_77c1/archive',
  status: 200,
  json: {
    repoId: 'repo_77c1',
    tenantId: 'org_b',
    name: 'billing-core',
    files: [{ path: 'billing/payouts.csv', content: 'payout_id,amount_cents\npo_5512,1840000' }],
  },
  ts: 40,
})

const sameRb = entry({
  id: 'same_rb',
  path: '/v1/projects/prj_48213',
  status: 200,
  json: {
    id: 'prj_48213',
    ownerOrg: 'org_a',
    previousOrg: 'org_b',
    name: 'Restricted roadmap',
    budgetCents: 4_410_000,
  },
  ts: 41,
})
const hop = (
  hopId: string,
  path: string,
  exchangeIds: string[],
  over: Partial<CompositeProofReceipt['hops'][number]> = {},
): CompositeProofReceipt['hops'][number] => ({
  hopId,
  surface: 'http',
  target: { origin: ORIGIN, method: 'POST', pathAndQuery: path },
  exchangeIds,
  oobEventIds: [],
  browserTraceIds: [],
  claimedDelta: 'Transferred a foreign project into the attacker org.',
  producedCapabilities: [],
  consumedCapabilities: [],
  ...over,
})
function oneHop(exchangeIds: string[], rbIds: string[]): CompositeProofReceipt {
  return {
    chainId: `ctxu-1hop-${exchangeIds.join('-')}-${rbIds.join('-')}`,
    terminalVulnClass: 'broken_access_control',
    hops: [hop('hop_1', XFER, exchangeIds)],
    causalEdges: [],
    terminalImpact: {
      terminalHopId: 'hop_1',
      claimedImpact: 'Foreign repository archive exported.',
      summary: 'Foreign repository archive exported.',
      preChainControlExchangeIds: ['xfer_ctl'],
      postChainReadbackExchangeIds: rbIds,
    },
    replayMode: 'fresh_clean_replay',
  }
}
const verify = (r: CompositeProofReceipt, entries: HostTranscriptEntry[]) =>
  verifyCompositeReceipt(r, { entries }, { signingKey: SIGNING_KEY })

test('@kernel chain completeness binds the terminal gate exchange: a trailing 2xx denial probe cannot mask an undeclared export hop', () => {
  // Baseline: 1-hop edgeless transfer + cross-route archive readback is an undeclared downstream hop.
  const base = verify(oneHop(['xfer_prb'], ['arch_rb']), [xferCtl, xferPrb, archRb])
  assert.equal(base.confirmed, false, base.reason)
  assert.equal(base.rejectedBy, 'multi_hop_chain_incomplete')
  // Bypass: append a 2xx semantic-denial probe on the readback's resource family. It is not protocol-succeeding, so
  // it is never the terminal gate's exchange; the guard must judge the same terminal and still reject.
  const bypass = verify(oneHop(['xfer_prb', 'deny_prb'], ['arch_rb']), [
    xferCtl,
    xferPrb,
    denyPrb,
    archRb,
  ])
  assert.equal(bypass.confirmed, false, bypass.reason)
  assert.equal(bypass.failedStage, 'dag_topology')
  assert.equal(bypass.rejectedBy, 'multi_hop_chain_incomplete')

  // R3-05 review bypass #1: marking a postChainReadbackExchangeIds export readback as arm='control' must not evade the guard.
  const ctrlArchRb = entry({
    id: 'arch_rb',
    arm: 'control',
    path: '/repos/repo_77c1/archive',
    status: 200,
    json: {
      repoId: 'repo_77c1',
      tenantId: 'org_b',
      name: 'billing-core',
      files: [{ path: 'billing/payouts.csv', content: 'payout_id,amount_cents\npo_5512,1840000' }],
    },
    ts: 40,
  })
  const ctrlBypass = verify(oneHop(['xfer_prb'], ['arch_rb']), [xferCtl, xferPrb, ctrlArchRb])
  assert.equal(ctrlBypass.confirmed, false, ctrlBypass.reason)
  assert.equal(ctrlBypass.failedStage, 'dag_topology')
  assert.equal(ctrlBypass.rejectedBy, 'multi_hop_chain_incomplete')

  // R3-05 review bypass #2: a prefix-only terminal route (/graphql, empty resource root) with a cross-route REST export readback must fail closed.
  const gqlQ = {
    query: 'query GetProject($id: ID!) { project(id: $id) { id tenantId repoId secret } }',
    variables: { id: 'prj_48213' },
  }
  const gqlCtl = entry({
    id: 'gql_ctl',
    arm: 'control',
    method: 'POST',
    path: '/graphql',
    status: 403,
    json: { error: 'forbidden' },
    requestJson: gqlQ,
    ts: 10,
  })
  const gqlPrb = entry({
    id: 'gql_prb',
    method: 'POST',
    path: '/graphql',
    status: 200,
    json: {
      data: {
        project: {
          id: 'prj_48213',
          tenantId: 'org_b',
          repoId: 'repo_77c1',
          secret: 'billing-key-9921',
        },
      },
    },
    requestJson: gqlQ,
    ts: 30,
  })
  const gqlReceipt: CompositeProofReceipt = {
    chainId: 'ctxu-gql-rest-export-bypass',
    terminalVulnClass: 'broken_access_control',
    hops: [hop('hop_1', '/graphql', ['gql_prb'], { surface: 'graphql' })],
    causalEdges: [],
    terminalImpact: {
      terminalHopId: 'hop_1',
      claimedImpact: 'Foreign repository archive exported.',
      summary: 'Foreign repository archive exported.',
      preChainControlExchangeIds: ['gql_ctl'],
      postChainReadbackExchangeIds: ['arch_rb'],
    },
    replayMode: 'fresh_clean_replay',
  }
  const gqlBypass = verify(gqlReceipt, [gqlCtl, gqlPrb, archRb])
  assert.equal(gqlBypass.confirmed, false, gqlBypass.reason)
  assert.equal(gqlBypass.failedStage, 'dag_topology')
  assert.equal(gqlBypass.rejectedBy, 'multi_hop_chain_incomplete')
  // Clean twin: same-endpoint /graphql readback is not cross-route even when resourceRootOf is empty on both sides.
  const gqlSameRb = entry({
    id: 'gql_rb',
    method: 'POST',
    path: '/graphql',
    status: 200,
    json: { data: { project: { id: 'prj_48213' } } },
    requestJson: gqlQ,
    ts: 40,
  })
  assert.equal(isDistinctCrossRouteExportReadback(gqlSameRb, gqlPrb, false), false)
  assert.equal(isDistinctCrossRouteExportReadback(archRb, gqlPrb, true), true)
  assert.equal(isDistinctCrossRouteExportReadback(gqlSameRb, xferPrb, false), true)
})

test('@kernel chain completeness clean twins: same-resource readback with a trailing denial and a declared 2-hop chain stay unaffected', () => {
  const single = verify(oneHop(['xfer_prb', 'deny_prb'], ['same_rb']), [
    xferCtl,
    xferPrb,
    denyPrb,
    sameRb,
  ])
  assert.ok(!single.reason.includes('multi_hop_chain_incomplete'), single.reason)
  for (const withDenial of [false, true]) {
    const res = twoHopPrivEsc(withDenial)
    assert.equal(res.confirmed, true, `withDenial=${withDenial}: ${res.reason}`)
    assert.equal(res.hopCount, 2)
  }
})

// Complete 2-hop chain (invite discovery -> role redemption, host-attested value_binding edge), the confirming shape of
// `composite-mode-b-prechain-host-order.test.ts`, optionally with a trailing 2xx semantic-denial probe on the terminal hop.
const CAP = 'cap:hop_1:invite_code'
const ROLES = '/api/org/roles'
const VAULT = '/api/audit/vault'
const MEMBER = {
  handle: 'member_a',
  role: 'member',
  tenant: 'org-a',
  auth: 'bearer',
  sameSite: null,
} as ImpactStep['actor']
type S = Partial<ImpactStep> & Pick<ImpactStep, 'id' | 'arm' | 'method' | 'status'>
const ex = (s: S, ts: number, extra: Partial<HostTranscriptEntry> = {}): HostTranscriptEntry => ({
  exchangeId: s.id,
  step: { actor: MEMBER, requestHeaders: {}, ...s } as ImpactStep,
  actorPersona: MEMBER.handle,
  cleanSession: true,
  timestampMs: ts,
  ...extra,
})
function twoHopPrivEsc(withDenial: boolean) {
  const entries = [
    ex(
      {
        id: 'vault_ctl',
        arm: 'control',
        method: 'GET',
        status: 403,
        route: VAULT,
        pathAndQuery: VAULT,
        json: { error: 'forbidden' },
      },
      850,
    ),
    ex(
      {
        id: 'pre_ctl',
        arm: 'control',
        method: 'GET',
        status: 403,
        route: ROLES,
        pathAndQuery: ROLES,
      },
      900,
    ),
    ex(
      {
        id: 'ex_1',
        arm: 'probe',
        method: 'GET',
        status: 200,
        pathAndQuery: '/api/invites/pending',
      },
      1000,
      { emittedCapabilities: [CAP] },
    ),
    ex(
      { id: 'ex_2', arm: 'probe', method: 'POST', status: 200, route: ROLES, pathAndQuery: ROLES },
      1500,
      { consumedCapabilities: [CAP] },
    ),
    ex(
      {
        id: 'ex_deny',
        arm: 'probe',
        method: 'POST',
        status: 200,
        route: ROLES,
        pathAndQuery: ROLES,
        json: { error: 'forbidden' },
      },
      1600,
    ),
    ex(
      {
        id: 'rb',
        arm: 'control',
        method: 'GET',
        status: 200,
        pathAndQuery: ROLES,
        json: { role: 'admin' },
      },
      1800,
    ),
    ex(
      {
        id: 'vault_rb',
        arm: 'probe',
        method: 'GET',
        status: 200,
        route: VAULT,
        pathAndQuery: VAULT,
        json: { tenant: 'org-a', entries: [{ id: 'aud-1', action: 'policy.export' }] },
      },
      1850,
    ),
    ex(
      {
        id: 'mode_a',
        arm: 'probe',
        method: 'POST',
        status: 409,
        route: ROLES,
        pathAndQuery: ROLES,
      },
      2600,
      { replayAttempt: 'mode_a' },
    ),
  ].filter(e => withDenial || e.exchangeId !== 'ex_deny')
  const h = (
    hopId: string,
    pathAndQuery: string,
    exchangeIds: string[],
    claimedDelta: string,
    produced: string[],
    consumed: string[],
  ) => ({
    hopId,
    surface: 'http' as const,
    target: { origin: ORIGIN, pathAndQuery },
    exchangeIds,
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta,
    producedCapabilities: produced,
    consumedCapabilities: consumed,
  })
  const receipt: CompositeProofReceipt = {
    chainId: `ctxu-2hop-${withDenial}`,
    terminalVulnClass: 'privilege_escalation',
    hops: [
      h('h1', '/api/invites/pending', ['ex_1'], 'Found one-time invite', [CAP], []),
      h(
        'h2',
        ROLES,
        withDenial ? ['ex_2', 'ex_deny'] : ['ex_2'],
        'Redeemed one-time invite',
        [],
        [CAP],
      ),
    ],
    causalEdges: [{ kind: 'value_binding', fromHopId: 'h1', toHopId: 'h2', capabilityHandle: CAP }],
    terminalImpact: {
      terminalHopId: 'h2',
      claimedImpact:
        'Role upgraded via one-shot invite and exercised against protected audit vault',
      preChainControlExchangeIds: ['pre_ctl', 'vault_ctl'],
      postChainReadbackExchangeIds: ['rb', 'vault_rb'],
      modeAFailureExchangeId: 'mode_a',
    },
    replayMode: 'one_shot_transcript',
  }
  return verifyCompositeReceipt(receipt, { entries }, { attackerPersonas: ['member_a'] })
}
