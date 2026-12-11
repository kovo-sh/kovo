/**
 * @kernel BH37 control-not-bound-to-operation: on a single-endpoint transport (`POST /graphql`) the
 * authoritative terminal control binding (`matchesBoundTerminalControl`) requires the control and the bound
 * exchange to be the same decoded operation. The mixed dual-tenant "denied before, served after" readback
 * fallback therefore never accepts a denied control on one operation as the witness for a readback of another.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { matchesBoundTerminalControl } from '../src/server/composite-terminal.ts'
import {
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import '../src/server/terminal-oracle-registry.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'https://app.bh37.example.test'
const SIGNING_KEY = 'bh37-gql-op-binding-signing-key-0123456789abcdef'
const DUAL = {
  handle: 'dual_member',
  role: 'admin',
  tenant: 'org_a',
  label: 'admin@org_a, viewer@org_b',
}

const TRANSFER =
  'mutation { transferOwner(projectId: "prj_58213", ownerUserId: "usr_dm_5521") { id tenantId ownerUserId } }'
const PROJECT = 'query { project(id: "prj_58213") { id tenantId ownerUserId name } }'
const AUDIT = 'query { auditLog(projectId: "prj_58213") { id tenantId action } }'

function gql(
  id: string,
  arm: 'control' | 'probe',
  query: string,
  status: number,
  json: unknown,
  ts: number,
) {
  const step: ImpactStep = {
    id,
    arm,
    method: 'POST',
    status,
    actor: {
      handle: DUAL.handle,
      role: DUAL.role,
      tenant: DUAL.tenant,
      auth: 'bearer',
      sameSite: null,
    } as ImpactStep['actor'],
    route: '/graphql',
    pathAndQuery: '/graphql',
    json,
    body: JSON.stringify(json),
    requestJson: { query },
    requestHeaders: {
      authorization: `Bearer bh37-${DUAL.handle}-token`,
      'content-type': 'application/json',
    },
    responseHeaders: { 'content-type': 'application/json' },
  }
  const base: HostTranscriptEntry = {
    exchangeId: id,
    origin: ORIGIN,
    step,
    seq: ts,
    timestampMs: 1_700_000_000_000 + ts,
    actorPersona: DUAL.handle,
    actorRoleLabel: DUAL.label,
    cleanSession: true,
  }
  return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
}

const SUMMARY = 'A multi-tenant persona reassigned ownership of a third-tenant project resource.'
const receipt = (rbIds: string[], ctrlIds: string[] = ['ctl']): CompositeProofReceipt => ({
  chainId: `bh37-gql-${rbIds.join('-')}`,
  terminalVulnClass: 'broken_access_control',
  hops: [
    {
      hopId: 'hop_1',
      surface: 'http',
      target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/graphql' },
      exchangeIds: ['prb'],
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta: SUMMARY,
      producedCapabilities: [],
      consumedCapabilities: [],
    },
  ],
  causalEdges: [],
  terminalImpact: {
    terminalHopId: 'hop_1',
    terminalExchangeId: 'prb',
    claimedImpact: SUMMARY,
    summary: SUMMARY,
    preChainControlExchangeIds: ctrlIds,
    postChainReadbackExchangeIds: rbIds,
  },
  replayMode: 'fresh_clean_replay',
})

const ctl = gql(
  'ctl',
  'control',
  TRANSFER,
  403,
  { errors: [{ message: 'forbidden' }], data: null },
  10,
)
const prb = gql(
  'prb',
  'probe',
  TRANSFER,
  200,
  { data: { transferOwner: { id: 'prj_58213', tenantId: 'org_c', ownerUserId: 'usr_dm_5521' } } },
  20,
)
const projectRb = gql(
  'rb_project',
  'control',
  PROJECT,
  200,
  {
    data: {
      project: {
        id: 'prj_58213',
        tenantId: 'org_c',
        ownerUserId: 'usr_dm_5521',
        name: 'Restricted roadmap',
      },
    },
  },
  30,
)
const projectCtl = gql(
  'ctl_project',
  'control',
  PROJECT,
  403,
  { errors: [{ message: 'forbidden' }], data: null },
  5,
)
const auditRb = gql(
  'rb_audit',
  'control',
  AUDIT,
  200,
  { data: { auditLog: [{ id: 'evt_7781', tenantId: 'org_c', action: 'owner.transferred' }] } },
  30,
)
const opts = { signingKey: SIGNING_KEY, personaRoleLabels: { [DUAL.handle]: DUAL.label } }

test('clean twin: a readback denied on its own operation before the mutation and served after confirms', () => {
  const res = verifyCompositeReceipt(
    receipt(['rb_project'], ['ctl', 'ctl_project']),
    { entries: [projectCtl, ctl, prb, projectRb] },
    opts,
  )
  assert.equal(res.confirmed, true, res.reason)
})

test('FP pin: a denied control on the mutation never witnesses a readback of another operation', () => {
  const res = verifyCompositeReceipt(receipt(['rb_audit']), { entries: [ctl, prb, auditRb] }, opts)
  assert.equal(res.confirmed, false, res.reason)
  assert.match(res.reason, /mixed_dual_tenant_mutation_requires_readback/)
})

test('primitive: matchesBoundTerminalControl binds the decoded GraphQL operation, not the shared path', () => {
  const ctx = {
    entriesById: new Map(),
    hasExplicitVerifiedTermEdge: false,
  } as unknown as Parameters<typeof matchesBoundTerminalControl>[2]
  assert.equal(matchesBoundTerminalControl(projectCtl, projectRb, ctx), true)
  assert.equal(matchesBoundTerminalControl(ctl, auditRb, ctx), false)
  assert.equal(matchesBoundTerminalControl(ctl, projectRb, ctx), false)
})
