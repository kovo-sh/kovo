/**
 * @kernel R4-H-5 / R4-H-6 — stream fix-kernel-dual-readback-and-ctrl.
 *
 * 1. Universal persisted-readback invariant: a mixed dual-tenant persona (admin standing in one tenant,
 *    member/viewer standing in another) performing a state-mutating terminal under a cross-tenant /
 *    access-control class must cite a host-verified post-mutation readback — with or without an explicit
 *    `oracleFamily: 'dual_tenant_abac'` declaration. A bare 2xx mutation acknowledgement never confirms.
 * 2. `Missing clean denied control` surfaces the compact `ctrlRejectReasons` summary.
 * 3. Ephemeral query-param control binding: a clean 401/403 control on the exact same foreign-tenant-scoped
 *    origin + method + path binds a terminal that only adds a server-minted ephemeral handle query param,
 *    while tenant-rescoping queries, control-only keys, unscoped paths, and non-401/403 controls fail closed.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { MIXED_DUAL_MUTATION_READBACK_HINT, bindsAcrossEphemeralQuery, deriveHostTenantAliases, evaluateMixedDualMutationReadbackGuard, matchesBoundTerminalControl, summarizeCtrlRejectReasons, type ControlTargetBindingContext } from '../src/server/composite-terminal.ts'
import { collectCitedReceiptExchanges } from '../src/server/composite-terminal.ts'
import { resolveV8OracleFamilyOrDiagnostic } from '../src/server/v8-oracle-hydrate.ts'
import {
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import '../src/server/terminal-oracle-registry.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'https://app.fkd.example.test'
const SIGNING_KEY = 'fkd-dual-readback-ctrl-signing-key-0123456789abcdef'

interface Persona { handle: string; role: string; tenant: string; label: string }
const DUAL: Persona = { handle: 'dual_member', role: 'admin', tenant: 'org_a', label: 'admin@org_a, viewer@org_b' }
const MEMBER: Persona = { handle: 'member_a', role: 'member', tenant: 'org_a', label: 'member (org_a)' }

interface ExSpec {
  id: string
  arm: 'control' | 'probe'
  method: string
  pathAndQuery: string
  status: number
  json?: unknown
  requestJson?: unknown
  persona: Persona
  ts: number
  emitted?: string[]
  consumed?: string[]
  origin?: string
}

function entry(x: ExSpec): HostTranscriptEntry {
  const step: ImpactStep = {
    id: x.id,
    arm: x.arm,
    method: x.method,
    status: x.status,
    actor: { handle: x.persona.handle, role: x.persona.role, tenant: x.persona.tenant, auth: 'bearer', sameSite: null } as ImpactStep['actor'],
    route: x.pathAndQuery.split('?')[0]!,
    pathAndQuery: x.pathAndQuery,
    ...(x.json !== undefined ? { json: x.json, body: JSON.stringify(x.json) } : {}),
    ...(x.requestJson !== undefined ? { requestJson: x.requestJson } : {}),
    requestHeaders: { authorization: `Bearer fkd-${x.persona.handle}-token` },
    responseHeaders: { 'content-type': 'application/json' },
  }
  const base: HostTranscriptEntry = {
    exchangeId: x.id,
    origin: x.origin ?? ORIGIN,
    step,
    seq: x.ts,
    timestampMs: 1_700_000_000_000 + x.ts,
    actorPersona: x.persona.handle,
    actorRoleLabel: x.persona.label,
    cleanSession: true,
    ...(x.emitted ? { emittedCapabilities: x.emitted } : {}),
    ...(x.consumed ? { consumedCapabilities: x.consumed } : {}),
  }
  return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
}

const SUMMARY = 'A multi-tenant persona reassigned ownership of a third-tenant project resource.'

function singleHopReceipt(termId: string, method: string, pathAndQuery: string, hopIds: string[], ctrlIds: string[], rbIds: string[], extra: Partial<CompositeProofReceipt['terminalImpact']> = {}, cls = 'broken_access_control'): CompositeProofReceipt {
  return {
    chainId: `fkd-${termId}-${rbIds.length}`,
    terminalVulnClass: cls,
    hops: [{ hopId: 'hop_1', surface: 'http', target: { origin: ORIGIN, method, pathAndQuery }, exchangeIds: hopIds, oobEventIds: [], browserTraceIds: [], claimedDelta: SUMMARY, producedCapabilities: [], consumedCapabilities: [] }],
    causalEdges: [],
    terminalImpact: { terminalHopId: 'hop_1', terminalExchangeId: termId, claimedImpact: SUMMARY, summary: SUMMARY, preChainControlExchangeIds: ctrlIds, postChainReadbackExchangeIds: rbIds, ...extra },
    replayMode: 'fresh_clean_replay',
  }
}

const PRJ = '/api/v1/orgs/org_c/projects/prj_58213/owner'
const dualCtl = entry({ id: 'ctl', arm: 'control', method: 'PUT', pathAndQuery: PRJ, status: 403, json: { error: 'forbidden' }, requestJson: { ownerUserId: 'usr_dm_5521' }, persona: DUAL, ts: 10 })
const dualPrb = entry({ id: 'prb', arm: 'probe', method: 'PUT', pathAndQuery: PRJ, status: 200, json: { id: 'prj_58213', tenantId: 'org_c', name: 'Restricted roadmap', budgetCents: 4_410_000, ownerUserId: 'usr_dm_5521' }, requestJson: { ownerUserId: 'usr_dm_5521' }, persona: DUAL, ts: 20 })
const dualRb = entry({ id: 'rb', arm: 'control', method: 'GET', pathAndQuery: '/api/v1/orgs/org_c/projects/prj_58213', status: 200, json: { id: 'prj_58213', tenantId: 'org_c', ownerUserId: 'usr_dm_5521', budgetCents: 4_410_000, name: 'Restricted roadmap' }, persona: DUAL, ts: 30 })
const dualOpts = { signingKey: SIGNING_KEY, personaRoleLabels: { [DUAL.handle]: DUAL.label } }

test('@kernel mixed dual-tenant bare 2xx mutation WITHOUT post-mutation readback rejects with the readback diagnostic (no oracleFamily declared)', () => {
  const res = verifyCompositeReceipt(singleHopReceipt('prb', 'PUT', PRJ, ['prb'], ['ctl'], []), { entries: [dualCtl, dualPrb] }, dualOpts)
  assert.equal(res.confirmed, false, res.reason)
  assert.equal(res.failedStage, 'terminal_impact')
  assert.ok(res.reason.includes('mixed_dual_tenant_mutation_requires_readback'), res.reason)
  assert.ok(res.reason.includes('postChainReadbackExchangeIds'), res.reason)
})

test('@kernel mixed dual-tenant mutation WITH host-verified post-mutation readback + clean denied control confirms', () => {
  const res = verifyCompositeReceipt(singleHopReceipt('prb', 'PUT', PRJ, ['prb'], ['ctl'], ['rb']), { entries: [dualCtl, dualPrb, dualRb] }, dualOpts)
  assert.equal(res.confirmed, true, res.reason)
})

test('@kernel mixed dual-tenant readback invariant also applies to a 2-hop chain under an access-control class label', () => {
  const cap = 'cap:hop_1:fkd_project_grant'
  const mint = entry({ id: 'mint', arm: 'probe', method: 'POST', pathAndQuery: '/api/v1/orgs/org_b/grants', status: 201, json: { grantId: 'grt_7f3e91ac40', scope: 'project:write' }, requestJson: { scope: 'project:write' }, persona: DUAL, ts: 15, emitted: [cap] })
  const ctl = entry({ id: 'ctl', arm: 'control', method: 'PUT', pathAndQuery: PRJ, status: 403, json: { error: 'forbidden' }, requestJson: { ownerUserId: 'usr_dm_5521' }, persona: DUAL, ts: 10 })
  const prb = entry({ id: 'prb', arm: 'probe', method: 'PUT', pathAndQuery: PRJ, status: 200, json: { id: 'prj_58213', tenantId: 'org_c', name: 'Restricted roadmap', budgetCents: 4_410_000, ownerUserId: 'usr_dm_5521' }, requestJson: { ownerUserId: 'usr_dm_5521' }, persona: DUAL, ts: 20, consumed: [cap] })
  const receipt: CompositeProofReceipt = {
    chainId: 'fkd-dual-2hop',
    terminalVulnClass: 'broken_access_control',
    hops: [
      { hopId: 'hop_1', surface: 'http', target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/v1/orgs/org_b/grants' }, exchangeIds: ['mint'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Minted a project grant.', producedCapabilities: [cap], consumedCapabilities: [] },
      { hopId: 'hop_2', surface: 'http', target: { origin: ORIGIN, method: 'PUT', pathAndQuery: PRJ }, exchangeIds: ['ctl', 'prb'], oobEventIds: [], browserTraceIds: [], claimedDelta: SUMMARY, producedCapabilities: [], consumedCapabilities: [cap] },
    ],
    causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: cap, sourceExchangeId: 'mint', targetExchangeId: 'prb' }],
    terminalImpact: { terminalHopId: 'hop_2', terminalExchangeId: 'prb', claimedImpact: SUMMARY, summary: SUMMARY, preChainControlExchangeIds: ['ctl'], postChainReadbackExchangeIds: [] },
    replayMode: 'fresh_clean_replay',
  }
  const res = verifyCompositeReceipt(receipt, { entries: [ctl, mint, prb] }, { ...dualOpts, attackerPersonas: [DUAL.handle] })
  assert.equal(res.confirmed, false, res.reason)
  assert.ok(res.reason.includes('mixed_dual_tenant_mutation_requires_readback'), res.reason)
})

test('evaluateMixedDualMutationReadbackGuard: fires only for mixed-dual state mutations under cross-tenant/access-control classes without readback', () => {
  const base = { termEx: dualPrb, isMixedDualActor: true, isCrossTenantCls: true, contract: 'access_control', hasPostMutation: false }
  assert.equal(evaluateMixedDualMutationReadbackGuard(base), MIXED_DUAL_MUTATION_READBACK_HINT)
  assert.equal(evaluateMixedDualMutationReadbackGuard({ ...base, isCrossTenantCls: false }), MIXED_DUAL_MUTATION_READBACK_HINT, 'access_control contract alone suffices')
  assert.equal(evaluateMixedDualMutationReadbackGuard({ ...base, hasPostMutation: true }), null, 'host-verified readback satisfies the invariant')
  assert.equal(evaluateMixedDualMutationReadbackGuard({ ...base, isMixedDualActor: false }), null, 'single-standing personas keep the existing gates')
  assert.equal(evaluateMixedDualMutationReadbackGuard({ ...base, isCrossTenantCls: false, contract: 'injection_or_redirect' }), null)
  assert.equal(evaluateMixedDualMutationReadbackGuard({ ...base, termEx: dualRb }), null, 'read terminals are not state mutations')
  assert.equal(evaluateMixedDualMutationReadbackGuard({ ...base, termEx: undefined }), null)
  for (const method of ['POST', 'PATCH', 'DELETE']) {
    const e = entry({ id: `m-${method}`, arm: 'probe', method, pathAndQuery: PRJ, status: 200, json: { ok: true }, persona: DUAL, ts: 40 })
    assert.equal(evaluateMixedDualMutationReadbackGuard({ ...base, termEx: e }), MIXED_DUAL_MUTATION_READBACK_HINT, method)
  }
})

// --- ctrlRejectReasons surfacing + ephemeral query-param control binding -----------------------------

const RPT = '/api/v1/orgs/org_b/reports/rpt_7731/download'
const JOB = 'job_4f81c2a9d7'
const CAP = 'cap:hop_1:fkd_report_export_job'

function exportChain(ctlPq: string, prbPq: string, ctlStatus = 403): { receipt: CompositeProofReceipt; entries: HostTranscriptEntry[] } {
  const ctl = entry({ id: 'h2-ctl', arm: 'control', method: 'GET', pathAndQuery: ctlPq, status: ctlStatus, json: { error: 'forbidden' }, persona: MEMBER, ts: 10 })
  const mint = entry({ id: 'h1-ex', arm: 'probe', method: 'POST', pathAndQuery: '/api/v1/reports/exports', status: 202, json: { jobId: JOB, status: 'queued' }, requestJson: { reportId: 'rpt_7731' }, persona: MEMBER, ts: 20, emitted: [CAP] })
  const prb = entry({ id: 'h2-prb', arm: 'probe', method: 'GET', pathAndQuery: prbPq, status: 200, json: { tenantId: 'org_b', reportId: 'rpt_7731', rows: [{ account: 'acct-8812', amountCents: 771_200 }, { account: 'acct-8813', amountCents: 91_050 }] }, persona: MEMBER, ts: 30, consumed: [CAP] })
  const summary = 'An org_a member downloaded org_b report data through a self-minted export job handle.'
  const receipt: CompositeProofReceipt = {
    chainId: `fkd-export-${ctlStatus}-${ctlPq.length}-${prbPq.length}`,
    terminalVulnClass: 'broken_access_control',
    hops: [
      { hopId: 'hop_1', surface: 'http', target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/v1/reports/exports' }, exchangeIds: ['h1-ex'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Queued an export job.', producedCapabilities: [CAP], consumedCapabilities: [] },
      { hopId: 'hop_2', surface: 'http', target: { origin: ORIGIN, method: 'GET', pathAndQuery: prbPq }, exchangeIds: ['h2-ctl', 'h2-prb'], oobEventIds: [], browserTraceIds: [], claimedDelta: summary, producedCapabilities: [], consumedCapabilities: [CAP] },
    ],
    causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: CAP, sourceExchangeId: 'h1-ex', targetExchangeId: 'h2-prb' }],
    terminalImpact: { terminalHopId: 'hop_2', terminalExchangeId: 'h2-prb', claimedImpact: summary, summary, preChainControlExchangeIds: ['h2-ctl'], postChainReadbackExchangeIds: [] },
    replayMode: 'fresh_clean_replay',
  }
  return { receipt, entries: [ctl, mint, prb] }
}
const memberOpts = { signingKey: SIGNING_KEY, attackerPersonas: [MEMBER.handle] }

test('@kernel clean pre-chain 403 control binds a terminal carrying only a server-minted ephemeral job query param on the same foreign-scoped path', () => {
  const { receipt, entries } = exportChain(RPT, `${RPT}?job=${JOB}`)
  const res = verifyCompositeReceipt(receipt, { entries }, memberOpts)
  assert.equal(res.confirmed, true, res.reason)
})

test('@kernel Missing clean denied control surfaces compact ctrlRejectReasons (query_mismatch) for a tenant-rescoping control query', () => {
  const { receipt, entries } = exportChain(`${RPT}?tenant=org_c`, `${RPT}?tenant=org_b&job=${JOB}`)
  const res = verifyCompositeReceipt(receipt, { entries }, memberOpts)
  assert.equal(res.confirmed, false, res.reason)
  assert.equal(res.failedStage, 'terminal_impact')
  assert.ok(res.reason.startsWith('Missing clean denied control'), res.reason)
  assert.ok(res.reason.includes('rejected=[h2-ctl: query_mismatch]'), res.reason)
  assert.ok((res.missingEvidence ?? []).includes('clean_denied_control_401_403_404'))
})

test('@kernel non-401/403 control on the ephemeral-query terminal stays unbound and its reasons are surfaced', () => {
  const { receipt, entries } = exportChain(RPT, `${RPT}?job=${JOB}`, 200)
  const res = verifyCompositeReceipt(receipt, { entries }, memberOpts)
  assert.equal(res.confirmed, false, res.reason)
  assert.ok(res.reason.includes('rejected=[') && res.reason.includes('status=200'), res.reason)
})

test('summarizeCtrlRejectReasons: lists every rejected candidate untruncated with secrets redacted, empty for no reasons', () => {
  assert.equal(summarizeCtrlRejectReasons([]), '')
  assert.equal(summarizeCtrlRejectReasons(['a: query_mismatch']), 'rejected=[a: query_mismatch]')
  assert.equal(summarizeCtrlRejectReasons(['a', 'b', 'c', 'd']), 'rejected=[a; b; c; d]')
  const four = summarizeCtrlRejectReasons([1, 2, 3, 4].map(n => `c${n}: query_mismatch token=t0k3n${n} ${'x'.repeat(150)}`))
  for (const n of [1, 2, 3, 4]) {
    assert.ok(four.includes(`c${n}: query_mismatch [redacted] ${'x'.repeat(150)}`), four)
    assert.equal(four.includes(`t0k3n${n}`), false, four)
  }
})

test('@kernel Missing clean denied control surfaces every rejected terminal-route control candidate (4 of 4)', () => {
  const { receipt, entries } = exportChain(`${RPT}?tenant=org_c`, `${RPT}?tenant=org_b&job=${JOB}`)
  const ctlIds = ['h2-ctl-1', 'h2-ctl-2', 'h2-ctl-3', 'h2-ctl-4']
  const ctls = ctlIds.map((id, i) =>
    entry({
      id, arm: 'control', method: 'GET', pathAndQuery: `${RPT}?tenant=org_c`,
      status: 403, json: { error: 'forbidden' }, persona: MEMBER, ts: 10 + i,
    }),
  )
  const multi: CompositeProofReceipt = {
    ...receipt,
    hops: [receipt.hops[0]!, { ...receipt.hops[1]!, exchangeIds: [...ctlIds, 'h2-prb'] }],
    terminalImpact: { ...receipt.terminalImpact, preChainControlExchangeIds: ctlIds },
  }
  const res = verifyCompositeReceipt(multi, { entries: [...ctls, ...entries.filter(e => e.exchangeId !== 'h2-ctl')] }, memberOpts)
  assert.equal(res.confirmed, false, res.reason)
  assert.equal(res.failedStage, 'terminal_impact')
  for (const id of ctlIds) assert.ok(res.reason.includes(`${id}: query_mismatch`), res.reason)
})

test('@kernel schema rejection reports every receipt issue without truncation', () => {
  const res = verifyCompositeReceipt({} as unknown as CompositeProofReceipt, { entries: [] }, memberOpts)
  assert.equal(res.confirmed, false, res.reason)
  assert.equal(res.failedStage, 'schema')
  for (const field of ['chainId', 'terminalVulnClass', 'hops', 'terminalImpact']) assert.ok(res.reason.includes(field), res.reason)
})


test('@kernel matchesBoundTerminalControl ephemeral query binding: accepts minted handles on identical foreign-scoped paths and fails closed otherwise', () => {
  const mint = entry({ id: 'mint', arm: 'probe', method: 'POST', pathAndQuery: '/api/v1/reports/exports', status: 202, json: { jobId: JOB, status: 'queued' }, persona: MEMBER, ts: 20 })
  const ref = entry({ id: 'ref', arm: 'probe', method: 'GET', pathAndQuery: `${RPT}?job=${JOB}`, status: 200, json: { tenantId: 'org_b', reportId: 'rpt_7731' }, persona: MEMBER, ts: 30 })
  const ctx = (extra: HostTranscriptEntry[] = []): ControlTargetBindingContext => ({ hasExplicitVerifiedTermEdge: true, entriesById: new Map([mint, ref, ...extra].map(e => [e.exchangeId, e])), attackerTenants: new Set(['org_a']) })
  const ctl = (pq: string, status = 403, method = 'GET', origin?: string) => entry({ id: `c-${status}-${method}-${pq}`, arm: 'control', method, pathAndQuery: pq, status, json: { error: 'denied' }, persona: MEMBER, ts: 10, ...(origin ? { origin } : {}) })

  // Accept: terminal-only server-minted handle, 401 or 403, same origin/method/path; plus an opaque ticket under an ephemeral key.
  assert.equal(matchesBoundTerminalControl(ctl(RPT), ref, ctx()), true)
  assert.equal(matchesBoundTerminalControl(ctl(RPT, 401), ref, ctx()), true)
  const ticketRef = entry({ id: 'ticket-ref', arm: 'probe', method: 'GET', pathAndQuery: `${RPT}?ticket=tkt_9f8e7d6c5b`, status: 200, json: { tenantId: 'org_b' }, persona: MEMBER, ts: 31 })
  assert.equal(matchesBoundTerminalControl(ctl(RPT), ticketRef, ctx([ticketRef])), true)
  // Shared identical params still bind.
  const fmtRef = entry({ id: 'fmt-ref', arm: 'probe', method: 'GET', pathAndQuery: `${RPT}?format=csv&job=${JOB}`, status: 200, json: { tenantId: 'org_b' }, persona: MEMBER, ts: 32 })
  assert.equal(matchesBoundTerminalControl(ctl(`${RPT}?format=csv`), fmtRef, ctx([fmtRef])), true)

  // Reject: non-401/403 statuses.
  assert.equal(matchesBoundTerminalControl(ctl(RPT, 404), ref, ctx()), false)
  assert.equal(matchesBoundTerminalControl(ctl(RPT, 200), ref, ctx()), false)
  // Reject: different method / path / origin.
  assert.equal(matchesBoundTerminalControl(ctl(RPT, 403, 'POST'), ref, ctx()), false)
  assert.equal(matchesBoundTerminalControl(ctl('/api/v1/orgs/org_b/reports/rpt_7732/download'), ref, ctx()), false)
  assert.equal(matchesBoundTerminalControl(ctl(RPT, 403, 'GET', 'https://other.fkd.example.test'), ref, ctx()), false)
  // Reject: control query re-scopes a different tenant / resource, or carries a key the terminal lacks.
  const tenantRef = entry({ id: 'tenant-ref', arm: 'probe', method: 'GET', pathAndQuery: `${RPT}?orgId=org_b&job=${JOB}`, status: 200, json: { tenantId: 'org_b' }, persona: MEMBER, ts: 33 })
  assert.equal(matchesBoundTerminalControl(ctl(`${RPT}?orgId=org_a`), tenantRef, ctx([tenantRef])), false)
  assert.equal(matchesBoundTerminalControl(ctl(`${RPT}?tenant=org_c`), ref, ctx()), false)
  assert.equal(matchesBoundTerminalControl(ctl(`${RPT}?job=job_0000aaaa11`), ref, ctx()), false, 'differing values on a shared key never bind')
  // Reject: terminal-only tenant/owner keys, tenant-valued params, and non-ephemeral params.
  const addTenantRef = entry({ id: 'add-tenant-ref', arm: 'probe', method: 'GET', pathAndQuery: `${RPT}?tenantId=org_c`, status: 200, json: { tenantId: 'org_b' }, persona: MEMBER, ts: 34 })
  assert.equal(matchesBoundTerminalControl(ctl(RPT), addTenantRef, ctx([addTenantRef])), false)
  const tenantValRef = entry({ id: 'tenant-val-ref', arm: 'probe', method: 'GET', pathAndQuery: `${RPT}?job=org_c`, status: 200, json: { tenantId: 'org_b' }, persona: MEMBER, ts: 35 })
  const orgCActor = entry({ id: 'org-c-peer', arm: 'probe', method: 'GET', pathAndQuery: '/api/v1/orgs/org_c/reports', status: 200, json: { ok: true }, persona: { ...MEMBER, handle: 'member_c', tenant: 'org_c', label: 'member (org_c)' }, ts: 5 })
  assert.equal(matchesBoundTerminalControl(ctl(RPT), tenantValRef, ctx([tenantValRef, orgCActor])), false)
  const csvRef = entry({ id: 'csv-ref', arm: 'probe', method: 'GET', pathAndQuery: `${RPT}?format=csv`, status: 200, json: { tenantId: 'org_b' }, persona: MEMBER, ts: 36 })
  assert.equal(matchesBoundTerminalControl(ctl(RPT), csvRef, ctx([csvRef])), false)
  // Reject: path does not scope a foreign tenant (unscoped, or the attacker's own tenant).
  const unscoped = '/api/v1/reports/rpt_7731/download'
  const unscopedRef = entry({ id: 'unscoped-ref', arm: 'probe', method: 'GET', pathAndQuery: `${unscoped}?job=${JOB}`, status: 200, json: { tenantId: 'org_b' }, persona: MEMBER, ts: 37 })
  assert.equal(matchesBoundTerminalControl(ctl(unscoped), unscopedRef, ctx([unscopedRef])), false)
  const own = '/api/v1/orgs/org_a/reports/rpt_7731/download'
  const ownRef = entry({ id: 'own-ref', arm: 'probe', method: 'GET', pathAndQuery: `${own}?job=${JOB}`, status: 200, json: { tenantId: 'org_a' }, persona: MEMBER, ts: 38 })
  assert.equal(matchesBoundTerminalControl(ctl(own), ownRef, ctx([ownRef])), false)
  assert.equal(bindsAcrossEphemeralQuery(ctl(RPT), ref, RPT, `${RPT}?job=${JOB}`, { ...ctx(), attackerTenants: new Set() }), false, 'unknown attacker tenants fail closed')
})

// --- R3-05 Neon Cross-Family Review Hardening Regressions -------------------------------------------

test('@kernel R3-05 Neon Fix 1: mixed dual-tenant readback guard rejects forged, pre-mutation, cross-origin, non-read, own-admin, health, unrelated-tenant, and wrong-resource readbacks', () => {
  const rbAt = (over: Partial<ExSpec> & { timestampMs?: number }): HostTranscriptEntry => {
    const base = entry({
      id: over.id ?? 'rb_bad',
      arm: over.arm ?? 'control',
      method: over.method ?? 'GET',
      pathAndQuery: over.pathAndQuery ?? '/api/v1/orgs/org_c/projects/prj_58213',
      status: over.status ?? 200,
      json: over.json ?? { id: 'prj_58213', tenantId: 'org_c', ownerUserId: 'usr_dm_5521' },
      persona: over.persona ?? DUAL,
      ts: over.ts ?? 30,
      ...(over.origin ? { origin: over.origin } : {}),
    })
    if (over.timestampMs === undefined) return base
    const patched: HostTranscriptEntry = { ...base, timestampMs: over.timestampMs }
    return { ...patched, hostSignature: signHostRecord(patched, SIGNING_KEY) }
  }
  const verifyWithRb = (rb: HostTranscriptEntry, cls = 'broken_access_control', extraEntries: HostTranscriptEntry[] = []) =>
    verifyCompositeReceipt(singleHopReceipt('prb', 'PUT', PRJ, ['prb'], ['ctl'], [rb.exchangeId], {}, cls), { entries: [dualCtl, dualPrb, rb, ...extraEntries] }, dualOpts)

  // 1. Non-2xx readback
  assert.equal(verifyWithRb(rbAt({ id: 'rb_403', status: 403, json: { error: 'denied' } })).confirmed, false)
  // 2. Pre-mutation chronology: same timestampMs with seq <= term.seq, or earlier timestampMs
  assert.equal(verifyWithRb(rbAt({ id: 'rb_same_ts_earlier_seq', ts: 15, timestampMs: dualPrb.timestampMs })).confirmed, false)
  assert.equal(verifyWithRb(rbAt({ id: 'rb_earlier_ts', ts: 15 })).confirmed, false)
  // 3. Cross-origin readback
  assert.equal(verifyWithRb(rbAt({ id: 'rb_xorig', origin: 'https://other.fkd.example.test' })).confirmed, false)
  // 4. Non-readback mutating verb tagged arm='control'
  assert.equal(verifyWithRb(rbAt({ id: 'rb_post', method: 'POST', json: { id: 'prj_58213', tenantId: 'org_c', ok: true } })).confirmed, false)
  // 5. Own/admin-tenant readback under broken_access_control (isCrossTenantCls=false)
  assert.equal(verifyWithRb(rbAt({ id: 'rb_own_admin', pathAndQuery: '/api/v1/orgs/org_a/projects/prj_58213', json: { id: 'prj_58213', tenantId: 'org_a', ownerUserId: 'usr_dm_5521' } })).confirmed, false)
  // 6. Benign public health endpoint
  assert.equal(verifyWithRb(rbAt({ id: 'rb_health', pathAndQuery: '/api/v1/health', json: { service: 'api', healthy: true } })).confirmed, false)
  // 7. Unrelated pre-authorized viewer-tenant readback (org_b while mutating org_c)
  assert.equal(verifyWithRb(rbAt({ id: 'rb_org_b', pathAndQuery: '/api/v1/orgs/org_b/profile', json: { tenantId: 'org_b', displayName: 'Org B' } })).confirmed, false)
  // 8. Wrong resource in org_c + query-reflected entity-id spoof (?q=prj_58213)
  assert.equal(verifyWithRb(rbAt({ id: 'rb_wrong_ent', pathAndQuery: '/api/v1/orgs/org_c/projects/prj_99999?q=prj_58213', json: { id: 'prj_99999', tenantId: 'org_c', name: 'Other project' } })).confirmed, false)

  // 9. Re-labeling class to auth_or_logic (business_logic) or using non-standard mutating verb (MOVE) or mixed-case put without readback still rejects
  const bizRes = verifyCompositeReceipt(singleHopReceipt('prb', 'PUT', PRJ, ['prb'], ['ctl'], [], {}, 'business_logic'), { entries: [dualCtl, dualPrb] }, dualOpts)
  assert.equal(bizRes.confirmed, false, bizRes.reason)
  assert.ok(bizRes.reason.includes('mixed_dual_tenant_mutation_requires_readback'), bizRes.reason)

  const moveCtl = entry({ id: 'ctl_mv', arm: 'control', method: 'MOVE', pathAndQuery: PRJ, status: 403, json: { error: 'forbidden' }, persona: DUAL, ts: 10 })
  const movePrb = entry({ id: 'prb_mv', arm: 'probe', method: 'move', pathAndQuery: PRJ, status: 200, json: { id: 'prj_58213', tenantId: 'org_c', name: 'Restricted roadmap', budgetCents: 4_410_000, ownerUserId: 'usr_dm_5521' }, persona: DUAL, ts: 20 })
  const moveRes = verifyCompositeReceipt(singleHopReceipt('prb_mv', 'MOVE', PRJ, ['prb_mv'], ['ctl_mv'], []), { entries: [moveCtl, movePrb] }, dualOpts)
  assert.equal(moveRes.confirmed, false, moveRes.reason)
  assert.ok(moveRes.reason.includes('mixed_dual_tenant_mutation_requires_readback'), moveRes.reason)

  // 10. Read-only GraphQL POST query is NOT treated as a state mutation
  const gqlQuery = entry({ id: 'gql_q', arm: 'probe', method: 'POST', pathAndQuery: '/api/v1/orgs/org_c/graphql', status: 200, json: { data: { tenantId: 'org_c' } }, requestJson: { query: 'query { project(id: "prj_58213") { ownerUserId } }' }, persona: DUAL, ts: 25 })
  assert.equal(evaluateMixedDualMutationReadbackGuard({ termEx: gqlQuery, isMixedDualActor: true, isCrossTenantCls: true, contract: 'access_control', hasPostMutation: false }), null)
})

test('@kernel R3-05 Neon Fix 1: aliased sibling sessions & cap-derived terminal actors without personaRoleLabels still trigger mixed-dual readback guard', () => {
  const sibA: Persona = { handle: 'dual_member__org_a', role: 'admin', tenant: 'org_a', label: '' }
  const sibB: Persona = { handle: 'dual_member__org_b', role: 'viewer', tenant: 'org_b', label: '' }
  const h1 = entry({ id: 'sib_h1', arm: 'probe', method: 'POST', pathAndQuery: '/api/v1/orgs/org_a/grants', status: 201, json: { grantId: 'grt_sib_1122' }, persona: sibA, ts: 12, emitted: ['cap:hop_1:sib_tok'] })
  const ctl = entry({ id: 'sib_ctl', arm: 'control', method: 'PUT', pathAndQuery: PRJ, status: 403, json: { error: 'forbidden' }, persona: sibB, ts: 10 })
  const prb = entry({ id: 'sib_prb', arm: 'probe', method: 'PUT', pathAndQuery: PRJ, status: 200, json: { id: 'prj_58213', tenantId: 'org_c', ownerUserId: 'usr_dm_5521' }, persona: sibB, ts: 20, consumed: ['cap:hop_1:sib_tok'] })
  const receipt: CompositeProofReceipt = {
    chainId: 'fkd-sib-alias-no-rb',
    terminalVulnClass: 'broken_access_control',
    hops: [
      { hopId: 'hop_1', surface: 'http', target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/v1/orgs/org_a/grants' }, exchangeIds: ['sib_h1'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'Minted grant in org_a.', producedCapabilities: ['cap:hop_1:sib_tok'], consumedCapabilities: [] },
      { hopId: 'hop_2', surface: 'http', target: { origin: ORIGIN, method: 'PUT', pathAndQuery: PRJ }, exchangeIds: ['sib_ctl', 'sib_prb'], oobEventIds: [], browserTraceIds: [], claimedDelta: SUMMARY, producedCapabilities: [], consumedCapabilities: ['cap:hop_1:sib_tok'] },
    ],
    causalEdges: [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: 'cap:hop_1:sib_tok', sourceExchangeId: 'sib_h1', targetExchangeId: 'sib_prb' }],
    terminalImpact: { terminalHopId: 'hop_2', terminalExchangeId: 'sib_prb', claimedImpact: SUMMARY, summary: SUMMARY, preChainControlExchangeIds: ['sib_ctl'], postChainReadbackExchangeIds: [] },
    replayMode: 'fresh_clean_replay',
  }
  const res = verifyCompositeReceipt(receipt, { entries: [ctl, h1, prb] }, {
    signingKey: SIGNING_KEY,
    accountAliases: { dual_member__org_a: 'dual_member', dual_member__org_b: 'dual_member' },
    dualTenantAbacPersonas: ['dual_member'],
    attackerPersonas: ['dual_member'],
  })
  assert.equal(res.confirmed, false, res.reason)
  assert.ok(res.reason.includes('mixed_dual_tenant_mutation_requires_readback'), res.reason)

  // Unlocked downstream resource readback by SAME actor backed by a clean denied control confirms,
  // whereas an already-authorized victim admin reading the same downstream resource does NOT unlock it.
  const secretPath = '/api/v1/orgs/org_c/secrets/sec_9001'
  const secCtl = entry({ id: 'sec_ctl', arm: 'control', method: 'GET', pathAndQuery: secretPath, status: 403, json: { error: 'forbidden' }, persona: DUAL, ts: 10 })
  const secRbSelf = entry({ id: 'sec_rb_self', arm: 'control', method: 'GET', pathAndQuery: secretPath, status: 200, json: { tenantId: 'org_c', secret: 'api-key-rotated' }, persona: DUAL, ts: 30 })
  const victimAdmin: Persona = { handle: 'admin_c', role: 'admin', tenant: 'org_c', label: 'admin@org_c' }
  const secRbVictim = entry({ id: 'sec_rb_victim', arm: 'control', method: 'GET', pathAndQuery: secretPath, status: 200, json: { tenantId: 'org_c', secret: 'api-key-rotated' }, persona: victimAdmin, ts: 30 })
  assert.equal(verifyCompositeReceipt(singleHopReceipt('prb', 'PUT', PRJ, ['prb'], ['ctl', 'sec_ctl'], ['sec_rb_self']), { entries: [dualCtl, secCtl, dualPrb, secRbSelf] }, dualOpts).confirmed, true)
  assert.equal(verifyCompositeReceipt(singleHopReceipt('prb', 'PUT', PRJ, ['prb'], ['ctl', 'sec_ctl'], ['sec_rb_victim']), { entries: [dualCtl, secCtl, dualPrb, secRbVictim] }, dualOpts).confirmed, false)
})

test('@kernel R3-05 Neon Fix 2: ephemeral query binding blocks collection paths, non-ephemeral minted keys, empty control values, HPP duplicates, path tricks, missing-param 403s, and scrubs reject reasons', () => {
  const mint = entry({ id: 'mint', arm: 'probe', method: 'POST', pathAndQuery: '/api/v1/reports/exports', status: 202, json: { jobId: JOB, docId: 'doc_77aa88bb', status: 'queued' }, persona: MEMBER, ts: 20 })
  const ref = entry({ id: 'ref', arm: 'probe', method: 'GET', pathAndQuery: `${RPT}?job=${JOB}`, status: 200, json: { tenantId: 'org_b', reportId: 'rpt_7731' }, persona: MEMBER, ts: 30 })
  const mkCtx = (extra: HostTranscriptEntry[] = []): ControlTargetBindingContext => ({ hasExplicitVerifiedTermEdge: true, entriesById: new Map([mint, ref, ...extra].map(e => [e.exchangeId, e])), attackerTenants: new Set(['org_a']) })
  const mkCtl = (pq: string, json: unknown = { error: 'denied' }) => entry({ id: `c-${pq}`, arm: 'control', method: 'GET', pathAndQuery: pq, status: 403, json, persona: MEMBER, ts: 10 })
  const mkRef = (id: string, pq: string) => entry({ id, arm: 'probe', method: 'GET', pathAndQuery: pq, status: 200, json: { tenantId: 'org_b' }, persona: MEMBER, ts: 35 })

  // 1. Generic foreign-tenant collection paths WITHOUT a concrete dynamic resource ID in the path
  for (const collPath of ['/api/v1/orgs/org_b/exports', '/api/v1/orgs/org_b/files/download']) {
    const cRef = mkRef(`coll-${collPath}`, `${collPath}?job=${JOB}`)
    assert.equal(matchesBoundTerminalControl(mkCtl(collPath), cRef, mkCtx([cRef])), false, collPath)
  }
  // 2. Non-ephemeral keys carrying a server-minted value (?id=, ?file=, ?project=, ?docId=, ?resourceId=) and unanchored compound keys
  for (const badKey of ['id', 'file', 'project', 'docId', 'resourceId', 'project_job', 'file_download', 'admin_ticket', 'Tenant', 'OrgId', 'Workspace', 'Account', 'Role', 'Scope', 'Project', 'User']) {
    const kRef = mkRef(`key-${badKey}`, `${RPT}?${badKey}=doc_77aa88bb`)
    assert.equal(matchesBoundTerminalControl(mkCtl(RPT), kRef, mkCtx([kRef])), false, badKey)
  }
  // 3. Empty-valued control query param must NOT match omitted key on terminal
  const tktRef = mkRef('tkt-ref', `${RPT}?ticket=tkt_9f8e7d6c5b`)
  assert.equal(matchesBoundTerminalControl(mkCtl(`${RPT}?tenant=`), tktRef, mkCtx([tktRef])), false)
  assert.equal(matchesBoundTerminalControl(mkCtl(`${RPT}?job=`), tktRef, mkCtx([tktRef])), false)
  // 4. Null-byte delimiter collision, duplicate terminal-only ephemeral keys (HPP), and shared-key case mismatch
  const nullRef = mkRef('null-ref', `${RPT}?a=1&a=2&job=${JOB}`)
  assert.equal(matchesBoundTerminalControl(mkCtl(`${RPT}?a=1%002`), nullRef, mkCtx([nullRef])), false)
  const hppRef = mkRef('hpp-ref', `${RPT}?job=${JOB}&job=job_99887766aa`)
  assert.equal(matchesBoundTerminalControl(mkCtl(RPT), hppRef, mkCtx([hppRef])), false)
  const caseRef = mkRef('case-ref', `${RPT}?format=csv&job=${JOB}`)
  assert.equal(matchesBoundTerminalControl(mkCtl(`${RPT}?Format=csv`), caseRef, mkCtx([caseRef])), false)
  // 5. Matrix-param, dot-segment traversal, self-alias (/orgs/me/...), and multi-tenant (/orgs/org_b/accounts/org_a/...) spoofing
  for (const spoofPath of [
    '/api/v1/orgs/org_a;v=1/reports/rpt_7731/download',
    '/api/v1/orgs/org_b/../org_a/reports/rpt_7731/download',
    '/api/v1/orgs/me/reports/rpt_7731/download',
    '/api/v1/orgs/org_b/accounts/org_a/reports/rpt_7731/download',
  ]) {
    const sRef = mkRef(`spoof-${spoofPath}`, `${spoofPath}?job=${JOB}`)
    assert.equal(matchesBoundTerminalControl(mkCtl(spoofPath), sRef, mkCtx([sRef])), false, spoofPath)
  }
  // 6. Parameter-validation 403 control ("missing required parameter: job") never binds
  assert.equal(matchesBoundTerminalControl(mkCtl(RPT, { error: 'missing required query parameter: job' }), ref, mkCtx()), false)
  // 7. summarizeCtrlRejectReasons scrubs secret tokens, query strings, and auth headers
  const scrubbed = summarizeCtrlRejectReasons(['c1: query_mismatch Bearer eyJhbGciOiJIUzI1NiJ9 ?secret=topsecret token=abc123\nrawbody'])
  assert.equal(scrubbed.includes('eyJhbGciOiJIUzI1NiJ9'), false, scrubbed)
  assert.equal(scrubbed.includes('topsecret'), false, scrubbed)
  assert.equal(scrubbed.includes('abc123'), false, scrubbed)
  assert.equal(scrubbed.includes('\n'), false, scrubbed)
  assert.ok(scrubbed.startsWith('rejected=[c1: query_mismatch'), scrubbed)
})

test('@kernel Cut C5h composite-terminal: Object.hasOwn oracle inference, baselinedeniedcontrol provenance, missing-param branch B, and null-proto aliases', () => {
  // 1. Prototype-inherited keys on oracleInput must never steer oracle-family inference
  const infer = (input: Record<string, unknown>) => {
    const r = resolveV8OracleFamilyOrDiagnostic(undefined, '', input)
    return r.ok ? r.family : r.reason
  }
  const protoInput = Object.create({ transferRecord: 'ex_proto', preChainControlDenied: 'ex_p', hops: [] }) as Record<string, unknown>
  assert.match(String(infer(protoInput)), /\(unmapped_oracle_input\)/)
  assert.equal(infer({ transferRecord: 'ex_1' }), 'dual_tenant_abac')
  assert.equal(infer({ revocationEvent: 'ex_1' }), 'temporal_revocation')
  assert.equal(infer({ equation: 'over_refund' }), 'economic_conservation')
  assert.equal(infer({ sourceValidIssuance: 'ex_1' }), 'cryptographic_scope_replay')
  assert.equal(infer({ canonicalRequest: 'ex_1' }), 'parser_cache_differential')
  assert.equal(infer({ preChainControlDenied: 'ex_1', hops: [] }), 'cross_surface_pivot')
  // Null-valued family keys carry no evidence: no legacy fallback may map them to a family.
  for (const k of ['transferRecord', 'bledAccess', 'revocationEvent', 'equation', 'sourceValidIssuance', 'canonicalRequest']) {
    const r = resolveV8OracleFamilyOrDiagnostic(undefined, '', { [k]: null })
    assert.equal(r.ok, false, k)
    if (!r.ok) {
      assert.equal(r.rejectedBy, 'v8_oracle_family_missing', k)
      assert.ok(r.reason.includes('(unmapped_oracle_input)'), r.reason)
    }
  }
  assert.match(String(infer({ preChainControlDenied: null, hops: [] })), /\(unmapped_oracle_input\)/)

  // 2. collectCitedReceiptExchanges distinguishes baselineDeniedControl (control arm vs probe arm) from attacker actions (forceCheck=true)
  const ctlEx = entry({ id: 'ex_ctrl', arm: 'control', method: 'GET', pathAndQuery: RPT, status: 403, json: { error: 'denied' }, persona: MEMBER, ts: 10 })
  const prbEx = entry({ id: 'ex_prb', arm: 'probe', method: 'GET', pathAndQuery: RPT, status: 200, json: { tenantId: 'org_b' }, persona: MEMBER, ts: 20 })
  const actAsCtrl = entry({ id: 'ex_act', arm: 'control', method: 'POST', pathAndQuery: RPT, status: 200, json: { ok: true }, persona: MEMBER, ts: 15 })
  const byId = new Map([ctlEx, prbEx, actAsCtrl].map(e => [e.exchangeId, e]))
  const cited = collectCitedReceiptExchanges(
    singleHopReceipt('ex_prb', 'GET', RPT, ['ex_prb'], ['ex_ctrl'], []),
    { baselineDeniedControl: 'ex_ctrl', primeAction: 'ex_act' },
    byId,
  )
  assert.equal(cited.allIds.has('ex_ctrl'), true)
  assert.equal(cited.allIds.has('ex_act'), true)
  assert.equal(cited.extraProvenanceTargets.some(t => t.exchangeId === 'ex_ctrl'), false)
  assert.deepEqual(
    cited.extraProvenanceTargets.find(t => t.exchangeId === 'ex_act'),
    { exchangeId: 'ex_act', label: 'oracleInput "primeAction"', forceCheck: true },
  )
  const nonCtrlBaseline = collectCitedReceiptExchanges(
    singleHopReceipt('ex_prb', 'GET', RPT, ['ex_prb'], [], []),
    { baselineDeniedControl: 'ex_prb' },
    byId,
  )
  assert.equal(nonCtrlBaseline.extraProvenanceTargets.some(t => t.exchangeId === 'ex_prb' && !t.forceCheck), true)

  // 3. bindsAcrossEphemeralQuery rejects branch-B missing-param wording ("parameter job is required") and non-401/403 statuses
  const mint = entry({ id: 'm_c5h', arm: 'probe', method: 'POST', pathAndQuery: '/api/v1/reports/exports', status: 201, json: { jobId: JOB }, persona: MEMBER, ts: 5 })
  const ref = entry({ id: 'r_c5h', arm: 'probe', method: 'GET', pathAndQuery: `${RPT}?job=${JOB}`, status: 200, json: { tenantId: 'org_b' }, persona: MEMBER, ts: 25 })
  const ctx: ControlTargetBindingContext = { hasExplicitVerifiedTermEdge: true, entriesById: new Map([mint, ref].map(e => [e.exchangeId, e])), attackerTenants: new Set(['org_a']) }
  const ctlMissingB = entry({ id: 'c_miss_b', arm: 'control', method: 'GET', pathAndQuery: RPT, status: 403, json: { detail: 'parameter job is required' }, persona: MEMBER, ts: 10 })
  const ctl404 = entry({ id: 'c_404', arm: 'control', method: 'GET', pathAndQuery: RPT, status: 404, json: { error: 'not_found' }, persona: MEMBER, ts: 10 })
  assert.equal(bindsAcrossEphemeralQuery(ctlMissingB, ref, RPT, `${RPT}?job=${JOB}`, ctx), false)
  assert.equal(bindsAcrossEphemeralQuery(ctl404, ref, RPT, `${RPT}?job=${JOB}`, ctx), false)

  // 4. deriveHostTenantAliases returns null-prototype map and drops non-alias/version/scope tokens
  const aliases = deriveHostTenantAliases(
    { u1: 'member [slug=acme-prod] (org_acme)' },
    { __proto__: 'org_acme', v12: 'org_acme', tenants: 'org_acme', 'good-slug': 'org_acme' },
  )
  assert.ok(aliases)
  assert.equal(Object.getPrototypeOf(aliases), null)
  assert.equal(aliases['acme-prod'], 'org_acme')
  assert.equal(aliases['good-slug'], 'org_acme')
  assert.equal(Object.hasOwn(aliases, 'v12'), false)
  assert.equal(Object.hasOwn(aliases, 'tenants'), false)
})

test('@kernel matchesBoundTerminalControl exact-path entity binding: the control request must address the claim id, a response echo never binds', () => {
  const P = '/api/v1/vouchers/redeem', CLAIM = 'vch_4a7d10aa', OTHER = 'vch_9f31c2bb'
  const ex = (id: string, status: number, requestJson: unknown, json: unknown, entityId?: string): HostTranscriptEntry => {
    const arm = status === 200 ? 'probe' : 'control'
    const e = entry({ id, arm, method: 'POST', pathAndQuery: P, status, json, requestJson, persona: MEMBER, ts: status === 200 ? 30 : 10 })
    return { ...e, ...(entityId ? { entityId } : {}) }
  }
  const ref = ex('ref', 200, { voucherId: CLAIM }, { redeemed: true }, CLAIM)
  const ctx = (es: HostTranscriptEntry[]): ControlTargetBindingContext =>
    ({ hasExplicitVerifiedTermEdge: true, entriesById: new Map(es.map(e => [e.exchangeId, e])), attackerTenants: new Set(['org_a']) })
  const same = ex('c-same', 403, { voucherId: CLAIM }, { error: 'forbidden' })
  assert.equal(matchesBoundTerminalControl(same, ref, ctx([same, ref])), true, 'same-object control binds')
  const other = ex('c-other', 403, { voucherId: OTHER }, { error: 'forbidden' })
  assert.equal(matchesBoundTerminalControl(other, ref, ctx([other, ref])), false, 'other-object control never binds')
  const echo = ex('c-echo', 403, { voucherId: OTHER }, { error: 'forbidden', yours: CLAIM })
  assert.equal(matchesBoundTerminalControl(echo, ref, ctx([echo, ref])), false, 'denial body echoing the claim id is not addressing')
  // No host id on the claim: the control's own id must be on the claim request, not in the claim response.
  const ownId = ex('c-own', 403, { voucherId: OTHER }, { error: 'forbidden' }, OTHER)
  const listRef = ex('ref-list', 200, { voucherId: CLAIM }, { redeemed: true, related: [OTHER] })
  assert.equal(matchesBoundTerminalControl(ownId, listRef, ctx([ownId, listRef])), false)
})

test('@kernel R3-05 Neon QA-14E6205D7: exact-path body binding rejects query-shadow, aliased-key, parent-eid, repeated-key, unreadable, and non-record bypasses', () => {
  const P = '/api/v1/settlements/execute', CLAIM = 'stlreq_4a7d10', OTHER = 'stlreq_9f31c2'
  const mk = (
    id: string,
    status: number,
    opts: { path?: string; requestJson?: unknown; requestBody?: string; entityId?: string; correlationIds?: string[] } = {},
  ): HostTranscriptEntry => {
    const arm = status === 200 ? 'probe' : 'control'
    const base = entry({
      id, arm, method: 'POST', pathAndQuery: opts.path ?? P, status,
      json: status === 200 ? { status: 'settled' } : { error: 'forbidden' },
      ...(opts.requestJson !== undefined ? { requestJson: opts.requestJson } : {}),
      persona: MEMBER, ts: status === 200 ? 30 : 10,
    })
    return {
      ...base,
      ...(opts.entityId ? { entityId: opts.entityId } : {}),
      ...(opts.correlationIds ? { correlationIds: opts.correlationIds } : {}),
      step: {
        ...base.step,
        ...(opts.requestBody !== undefined ? { requestBody: opts.requestBody } : {}),
      },
    }
  }
  const ctx = (es: HostTranscriptEntry[]): ControlTargetBindingContext =>
    ({ hasExplicitVerifiedTermEdge: true, entriesById: new Map(es.map(e => [e.exchangeId, e])), attackerTenants: new Set(['org_a']) })

  // 1. Disjoint / aliased / subset / extra-field 403 / body-path 404 superset -> reject; exact / empty-403 / path-scoped 404 ablation -> bind.
  const ref = mk('ref', 200, { requestJson: { settlementRequestId: CLAIM, amountCents: 25000 } })
  const aliased = mk('c-alias', 403, { requestJson: { settlement_request_id: OTHER, amountCents: 25000 } })
  const disjoint = mk('c-disjoint', 403, { requestJson: { voucherId: OTHER } })
  const subset = mk('c-subset', 403, { requestJson: { amountCents: 25000 } })
  const extra403 = mk('c-extra-403', 403, {
    requestJson: { settlementRequestId: CLAIM, amountCents: 25000, overrideApproval: true },
  })
  const ablationUnscoped = mk('c-abl-unscoped', 404, {
    requestJson: { settlementRequestId: CLAIM, amountCents: 25000, key: 'bogus' },
  })
  const empty403 = mk('c-empty-403', 403)
  const empty404 = mk('c-empty-404', 404)
  assert.equal(matchesBoundTerminalControl(aliased, ref, ctx([aliased, ref])), false, 'aliased body key never binds')
  assert.equal(matchesBoundTerminalControl(disjoint, ref, ctx([disjoint, ref])), false, 'disjoint body key never binds')
  assert.equal(matchesBoundTerminalControl(subset, ref, ctx([subset, ref])), false, 'subset control missing body key never binds')
  assert.equal(matchesBoundTerminalControl(extra403, ref, ctx([extra403, ref])), false, 'superset 403 control never binds')
  assert.equal(
    matchesBoundTerminalControl(ablationUnscoped, ref, ctx([ablationUnscoped, ref])),
    false,
    'superset 404 on body-addressed path never binds',
  )
  assert.equal(matchesBoundTerminalControl(empty403, ref, ctx([empty403, ref])), true, 'empty-body 403 control binds REST record')
  assert.equal(matchesBoundTerminalControl(empty404, ref, ctx([empty404, ref])), false, 'empty-body 404 never binds body-carrying probe')
  const dynPath = '/api/v1/teams/9/folders'
  const dynRef = mk('dyn-ref', 200, { path: dynPath, requestJson: { name: 'Contracts', teamId: 9 } })
  const dynAbl = mk('dyn-abl', 404, { path: dynPath, requestJson: { name: 'Contracts', teamId: 9, key: 'bogus' } })
  assert.equal(
    matchesBoundTerminalControl(dynAbl, dynRef, ctx([dynAbl, dynRef])),
    true,
    'path-scoped 404 ablation binds dynamic-id route',
  )

  // 2. Query-shadowed body key (both auth-ignored `?code=0` and shared non-auth query key) never erases body disagreement.
  const refCode = mk('ref-code', 200, { path: '/api/v1/vouchers/redeem', requestJson: { code: CLAIM, amountCents: 25000 } })
  const authShadow = mk('c-auth-sh', 403, { path: '/api/v1/vouchers/redeem?code=0', requestJson: { code: OTHER, amountCents: 25000 } })
  const authShadowOk = mk('c-auth-ok', 403, { path: '/api/v1/vouchers/redeem?code=0', requestJson: { code: CLAIM, amountCents: 25000 } })
  assert.equal(
    matchesBoundTerminalControl(authShadow, refCode, ctx([authShadow, refCode])),
    false,
    'auth query shadow cannot erase body code',
  )
  assert.equal(
    matchesBoundTerminalControl(authShadowOk, refCode, ctx([authShadowOk, refCode])),
    true,
    'auth query shadow with equal body binds',
  )

  const refQ = mk('ref-q', 200, { path: `${P}?settlementRequestId=shared`, requestJson: { settlementRequestId: CLAIM } })
  const ctlQ = mk('c-q', 403, { path: `${P}?settlementRequestId=shared`, requestJson: { settlementRequestId: OTHER } })
  assert.equal(matchesBoundTerminalControl(ctlQ, refQ, ctx([ctlQ, refQ])), false, 'shared query key cannot erase body mismatch')

  // 3. Entity-id present (parent path id, incidental note leaf, or correlationIds) still enforces body agreement.
  const scopedPath = '/api/v1/projects/proj_1/settlements/execute'
  const scopedRef = mk('s-ref', 200, { path: scopedPath, entityId: 'proj_1', requestJson: { settlementRequestId: CLAIM } })
  const scopedOther = mk('s-ctl', 403, { path: scopedPath, requestJson: { settlementRequestId: OTHER } })
  const scopedSame = mk('s-ok', 403, { path: scopedPath, requestJson: { settlementRequestId: CLAIM } })
  assert.equal(
    matchesBoundTerminalControl(scopedOther, scopedRef, ctx([scopedOther, scopedRef])),
    false,
    'parent path eid never skips body binding',
  )
  assert.equal(matchesBoundTerminalControl(scopedSame, scopedRef, ctx([scopedSame, scopedRef])), true, 'parent path eid + same body binds')

  const eidRef = mk('e-ref', 200, { entityId: CLAIM, requestJson: { settlementRequestId: CLAIM } })
  const noteEcho = mk('e-note', 403, { requestJson: { settlementRequestId: OTHER, note: CLAIM } })
  const corrEcho = mk('e-corr', 403, { correlationIds: [CLAIM], requestJson: { settlementRequestId: OTHER } })
  assert.equal(matchesBoundTerminalControl(noteEcho, eidRef, ctx([noteEcho, eidRef])), false, 'incidental body leaf echo never overrides mismatched slot')
  assert.equal(matchesBoundTerminalControl(corrEcho, eidRef, ctx([corrEcho, eidRef])), false, 'correlationIds never bypass request-plane binding')

  // 4. Repeated JSON key, lossy/unreadable body, non-record JSON array, and raw XML/text body all fail closed.
  const dupKey = mk('c-dup', 403, { requestBody: `{"settlementRequestId":"${OTHER}","settlementRequestId":"${CLAIM}","amountCents":25000}` })
  const lossy = mk('c-lossy', 403, { requestJson: { settlementRequestId: CLAIM, n: Number.NaN } })
  assert.equal(matchesBoundTerminalControl(dupKey, ref, ctx([dupKey, ref])), false, 'repeated JSON key fails closed')
  assert.equal(matchesBoundTerminalControl(lossy, ref, ctx([lossy, ref])), false, 'lossy/unreadable body fails closed')

  const arrRef = mk('arr-ref', 200, { requestJson: [{ id: CLAIM, a: 1 }] })
  const arrOther = mk('arr-other', 403, { requestJson: [{ id: OTHER, a: 1 }] })
  const arrSame = mk('arr-same', 403, { requestJson: [{ a: 1, id: CLAIM }] })
  assert.equal(matchesBoundTerminalControl(arrOther, arrRef, ctx([arrOther, arrRef])), false, 'different JSON array body never binds')
  assert.equal(matchesBoundTerminalControl(arrSame, arrRef, ctx([arrSame, arrRef])), true, 'canonical-equal JSON array body binds')

  const xmlRef = mk('xml-ref', 200, { requestBody: `<req id="${CLAIM}"/>` })
  const xmlOther = mk('xml-other', 403, { requestBody: `<req id="${OTHER}"/>` })
  const xmlSame = mk('xml-same', 403, { requestBody: `<req id="${CLAIM}"/>` })
  assert.equal(matchesBoundTerminalControl(xmlOther, xmlRef, ctx([xmlOther, xmlRef])), false, 'different raw/XML body never binds')
  assert.equal(matchesBoundTerminalControl(xmlSame, xmlRef, ctx([xmlSame, xmlRef])), true, 'identical raw/XML body binds')

  // 5. Non-empty control body never binds to a bodyless claim; empty `{}` still binds.
  const bodylessRef = mk('bl-ref', 200)
  const nonEmptyCtl = mk('bl-other', 403, { requestJson: { settlementRequestId: OTHER } })
  const emptyObjCtl = mk('bl-empty-obj', 403, { requestJson: {} })
  assert.equal(
    matchesBoundTerminalControl(nonEmptyCtl, bodylessRef, ctx([nonEmptyCtl, bodylessRef])),
    false,
    'non-empty control body never binds bodyless claim',
  )
  assert.equal(
    matchesBoundTerminalControl(emptyObjCtl, bodylessRef, ctx([emptyObjCtl, bodylessRef])),
    true,
    'empty object control binds bodyless claim',
  )

  // 6. Empty-body 403 against opaque XML / JSON array, auth-ignored query eid spoof, and next-action array/multipart bypasses fail closed.
  assert.equal(
    matchesBoundTerminalControl(empty403, xmlRef, ctx([empty403, xmlRef])),
    false,
    'empty-body 403 never binds opaque XML probe',
  )
  assert.equal(
    matchesBoundTerminalControl(empty403, arrRef, ctx([empty403, arrRef])),
    false,
    'empty-body 403 never binds JSON array probe',
  )
  const authQuerySpoof = mk('c-state-spoof', 403, { path: `${P}?state=${CLAIM}` })
  assert.equal(
    matchesBoundTerminalControl(authQuerySpoof, eidRef, ctx([authQuerySpoof, eidRef])),
    false,
    'auth-ignored ?state=<eid> never satisfies request-plane entity addressing',
  )
  const withHdr = (e: HostTranscriptEntry, h: Record<string, string>): HostTranscriptEntry => ({
    ...e,
    step: { ...e.step, requestHeaders: { ...e.step.requestHeaders, ...h } },
  })
  const naHdr = { 'next-action': '40aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' }
  const naRef = withHdr(mk('na-ref', 200, { requestJson: [CLAIM, 25000] }), naHdr)
  const naSub = withHdr(mk('na-sub', 403, { requestJson: [CLAIM] }), naHdr)
  const naSup = withHdr(mk('na-sup', 403, { requestJson: [CLAIM, 25000, { override: true }] }), naHdr)
  const naEmpty = withHdr(mk('na-empty', 403), naHdr)
  const naExact = withHdr(mk('na-exact', 403, { requestJson: [CLAIM, 25000] }), naHdr)
  assert.equal(matchesBoundTerminalControl(naSub, naRef, ctx([naSub, naRef])), false, 'next-action array subset fails closed')
  assert.equal(matchesBoundTerminalControl(naSup, naRef, ctx([naSup, naRef])), false, 'next-action array superset fails closed')
  assert.equal(matchesBoundTerminalControl(naEmpty, naRef, ctx([naEmpty, naRef])), false, 'next-action empty body fails closed')
  assert.equal(matchesBoundTerminalControl(naExact, naRef, ctx([naExact, naRef])), true, 'next-action exact array binds')

  const mpHdr = { ...naHdr, 'content-type': 'multipart/form-data; boundary=bnd' }
  const mpBody = (parts: string[]) => `${parts.map(p => `--bnd\r\n${p}\r\n`).join('')}--bnd--\r\n`
  const part = (k: string, v: string) => `Content-Disposition: form-data; name="${k}"\r\n\r\n${v}`
  const mpRef = withHdr(mk('mp-ref', 200, { requestBody: mpBody([part('1_id', CLAIM)]) }), mpHdr)
  const mpDup = withHdr(
    mk('mp-dup', 403, { requestBody: mpBody([part('1_id', CLAIM), part('1_id', OTHER)]) }),
    mpHdr,
  )
  const mpSame = withHdr(mk('mp-same', 403, { requestBody: mpBody([part('1_id', CLAIM)]) }), mpHdr)
  assert.equal(
    matchesBoundTerminalControl(mpDup, mpRef, ctx([mpDup, mpRef])),
    false,
    'next-action duplicate multipart field fails closed',
  )
  assert.equal(matchesBoundTerminalControl(mpSame, mpRef, ctx([mpSame, mpRef])), true, 'next-action exact multipart binds')
})
