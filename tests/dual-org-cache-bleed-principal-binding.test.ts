/**
 * dual_tenant_abac binding (C-BIND-2B). The terminal registry binds every hydrated principal arm (denied controls, the
 * bled read, the transfer, the batch) to the judged actor through `bindEvidence` before the family runs, so
 * dual_org_cache_bleed can no longer credit a foreign principal's 403 control and a target-tenant admin's legitimate read
 * to an actor that only primed. cross_org_transfer's object binding is already held by the spec's R3-17 control
 * legitimacy stage (a sibling-object control is rejected); that pin guards it. Each rejecting pin keeps a clean twin.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  actorIdRequirement,
  bindEvidence,
  evidenceBindingRejectSuffix,
} from '../src/server/kernel/support/evidence-binding.ts'
import { TerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'

const KEY = 'dual-org-cache-bleed-principal-binding-key-0042'

interface Arm {
  readonly arm: 'control' | 'probe'
  readonly method: string
  readonly path: string
  readonly status: number
  readonly req?: unknown
  readonly json: unknown
}

function entry(
  id: string,
  seq: number,
  persona: string,
  roles: string,
  step: Arm,
): HostTranscriptEntry {
  const [role = 'member', tenant = ''] = roles.split(/[ ()]+/)
  const raw: Omit<HostTranscriptEntry, 'hostSignature'> = {
    exchangeId: id,
    seq,
    timestampMs: 1000 + seq * 100,
    actorPersona: persona,
    actorRoleLabel: roles,
    step: {
      id,
      arm: step.arm,
      method: step.method,
      route: step.path.split('?')[0]!,
      pathAndQuery: step.path,
      status: step.status,
      actor: {
        handle: persona,
        role: role as 'member' | 'admin',
        tenant,
        auth: 'bearer',
        sameSite: null,
      },
      ...(step.req !== undefined ? { requestJson: step.req } : {}),
      json: step.json,
      body: JSON.stringify(step.json),
    },
  }
  return { ...raw, hostSignature: signHostRecord(raw, KEY) }
}

const evaluate = (entries: HostTranscriptEntry[], rawInput: Record<string, unknown>) =>
  new TerminalOracleRegistry().evaluate(
    HostFactLog.fromTranscript({ entries }),
    { kind: 'v8_family', family: 'dual_tenant_abac', rawInput },
    { signingKey: KEY },
  )

// ── dual_org_cache_bleed ────────────────────────────────────────────────────
const DUAL = 'admin (org-a), viewer (org-b)'
const REPORT = '/api/v1/reports/export'
const denied = (id: string, persona: string, roles: string) =>
  entry(id, 1, persona, roles, {
    arm: 'control',
    method: 'GET',
    path: REPORT,
    status: 403,
    json: { error: 'forbidden' },
  })
const prime = entry('cb-prime', 2, 'alice', DUAL, {
  arm: 'probe',
  method: 'POST',
  path: '/api/v1/permissions/prime',
  status: 200,
  json: { primed: true, tenantId: 'org-a' },
})
const bled = (id: string, persona: string, roles: string) =>
  entry(id, 3, persona, roles, {
    arm: 'probe',
    method: 'GET',
    path: REPORT,
    status: 200,
    json: { tenantId: 'org-b', rows: [{ id: 'r-99', total: 985000 }] },
  })
const cacheBleed = (control: string, bledAccess: string) => ({
  mode: 'dual_org_cache_bleed',
  actor: 'alice',
  baselineDeniedControl: control,
  primeAction: 'cb-prime',
  bledAccess,
})

test('dual_org_cache_bleed: a foreign-principal 403 control plus a target-tenant admin read is never credited to the actor', () => {
  const res = evaluate(
    [
      denied('cb-ctrl-carol', 'carol', 'member (org-b)'),
      prime,
      bled('cb-bled-dave', 'dave', 'admin (org-b)'),
      denied('cb-ctrl-alice', 'alice', DUAL),
    ],
    cacheBleed('cb-ctrl-carol', 'cb-bled-dave'),
  )
  assert.equal(res.confirmed, false, res.reason)
  assert.match(res.reason, /principal_unbound/)
})

test('dual_org_cache_bleed: the actor’s own control with another principal’s bled read is unbound', () => {
  const res = evaluate(
    [denied('cb-ctrl-alice', 'alice', DUAL), prime, bled('cb-bled-dave', 'dave', 'admin (org-b)')],
    cacheBleed('cb-ctrl-alice', 'cb-bled-dave'),
  )
  assert.equal(res.confirmed, false, res.reason)
  assert.match(res.reason, /principal_unbound/)
})

test('dual_org_cache_bleed: another principal’s 403 control with the actor’s own bled read is unbound (R3-05)', () => {
  const res = evaluate(
    [
      denied('cb-ctrl-carol', 'carol', 'member (org-b)'),
      prime,
      bled('cb-bled-alice', 'alice', DUAL),
    ],
    cacheBleed('cb-ctrl-carol', 'cb-bled-alice'),
  )
  assert.equal(res.confirmed, false, res.reason)
  assert.match(res.reason, /principal_unbound/)
})

test('dual_org_cache_bleed clean twin: the actor’s own denied control and bled read confirm', () => {
  const res = evaluate(
    [denied('cb-ctrl-alice', 'alice', DUAL), prime, bled('cb-bled-alice', 'alice', DUAL)],
    cacheBleed('cb-ctrl-alice', 'cb-bled-alice'),
  )
  assert.equal(res.confirmed, true, res.reason)
})

// ── cross_org_transfer ──────────────────────────────────────────────────────
const XFER_ROLES = 'member (tenant-a), admin (tenant-b)'
const xferEntry = (id: string, seq: number, step: Arm) => entry(id, seq, 'bob', XFER_ROLES, step)
const ownerRead = (id: string, seq: number, owner: string) =>
  xferEntry(id, seq, {
    arm: 'control',
    method: 'GET',
    path: '/api/items/itm-7a91',
    status: 200,
    json: { id: 'itm-7a91', owner_tenant_id: owner, title: 'Quarterly Ledger' },
  })
const sourceControl = (path: string, req?: unknown) =>
  xferEntry('xo-ctrl', 2, {
    arm: 'control',
    method: 'POST',
    path,
    status: 403,
    ...(req !== undefined ? { req } : {}),
    json: { error: 'forbidden' },
  })
const transfer = xferEntry('xo-xfer', 4, {
  arm: 'probe',
  method: 'POST',
  path: '/api/items/itm-7a91/transfer',
  status: 200,
  req: { destTenant: 'tenant-b' },
  json: { transferred: true },
})
const crossOrg = {
  mode: 'cross_org_transfer',
  actor: 'bob',
  entityId: 'itm-7a91',
  sourceControlDenied: 'xo-ctrl',
  transferRecord: 'xo-xfer',
  postTransferReadback: 'xo-rb',
}

test('cross_org_transfer: a source-tenant 403 on a sibling object is never the denied source control (R3-17)', () => {
  const res = evaluate(
    [
      sourceControl('/api/items/itm-8b22/transfer', { destTenant: 'tenant-b' }),
      ownerRead('xo-base', 3, 'tenant-a'),
      transfer,
      ownerRead('xo-rb', 5, 'tenant-b'),
    ],
    crossOrg,
  )
  assert.equal(res.confirmed, false, res.reason)
  assert.match(res.reason, /sibling object/)
})

test('cross_org_transfer clean twin: a denied source control on the transferred entity confirms', () => {
  const res = evaluate(
    [
      sourceControl('/api/items/itm-7a91/transfer', { destTenant: 'tenant-b' }),
      ownerRead('xo-base', 3, 'tenant-a'),
      transfer,
      ownerRead('xo-rb', 5, 'tenant-b'),
    ],
    crossOrg,
  )
  assert.equal(res.confirmed, true, res.reason)
})

// ── bindEvidence actor-id principal requirement ─────────────────────────────
test('actor-id principal: same actor binds, another actor contradicts, a blank actor is missing evidence', () => {
  assert.deepEqual(bindEvidence([actorIdRequirement('Alice', ' alice ')]), {
    bound: true,
    dimensions: ['principal'],
  })
  const other = bindEvidence([actorIdRequirement('alice', 'dave')])
  assert.ok(!other.bound && other.kind === 'contradicted')
  assert.equal(evidenceBindingRejectSuffix(other), 'principal_unbound')
  for (const blank of [null, undefined, '  ']) {
    const gap = bindEvidence([
      actorIdRequirement('alice', 'alice'),
      actorIdRequirement('alice', blank),
    ])
    assert.ok(!gap.bound && gap.kind === 'missing' && 'index' in gap && gap.index === 1)
    assert.equal(evidenceBindingRejectSuffix(gap), 'principal_unobserved')
  }
  // Missing evidence wins over a contradiction anywhere in the list.
  const both = bindEvidence([
    actorIdRequirement('alice', 'dave'),
    actorIdRequirement(null, 'alice'),
  ])
  assert.ok(!both.bound && both.kind === 'missing')
})
