/**
 * Contract: ONE canonical cross-tenant vuln-class predicate (`isCrossTenantClass`) drives both the
 * single-receipt (`verifyReceipt`) and composite (`verifyCompositeReceipt`) kernels — no drifted
 * per-verifier wordlists — and the retired dead kernel helpers stay deleted.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import {
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import { isCrossTenantClass } from '../src/server/kernel/support/conversion-guards.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import {
  isUnverifiedTargetProbeStub,
  verifyReceipt,
  type ProofReceipt,
} from '../src/server/proof-receipt.ts'
import '../src/server/terminal-oracle-registry.ts'

const ORIGIN = 'https://api.example.test'
const KEY = 'cross-tenant-class-parity-signing-key-0123456789abcdef'
const MEMBER_A = {
  handle: 'member_a',
  role: 'member' as const,
  tenant: 'tenant-a',
  label: 'member (tenant-a)',
}

let clock = 1_000
function entry(
  id: string,
  arm: ImpactStep['arm'],
  method: string,
  status: number,
  pathAndQuery: string,
  persona: typeof MEMBER_A | null,
  json: unknown,
): HostTranscriptEntry {
  clock += 100
  const step: ImpactStep = {
    id,
    arm,
    method,
    status,
    route: pathAndQuery.split('?')[0] ?? '/',
    pathAndQuery,
    actor: persona
      ? {
          handle: persona.handle,
          role: persona.role,
          tenant: persona.tenant,
          auth: 'bearer',
          sameSite: null,
        }
      : { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null },
    json,
    body: JSON.stringify(json),
    requestHeaders: persona ? { authorization: `Bearer tok-${persona.handle}` } : {},
    responseHeaders: { 'content-type': 'application/json' },
  }
  const base: HostTranscriptEntry = {
    exchangeId: id,
    seq: clock,
    origin: ORIGIN,
    timestampMs: clock,
    cleanSession: true,
    step,
    actorPersona: persona?.handle ?? null,
    actorRoleLabel: persona?.label ?? null,
  }
  return { ...base, hostSignature: signHostRecord(base, KEY) }
}

/** Async job-stub probe, then a same-tree readback that discloses ONLY the prober's own tenant data. */
function ownTenantStubTranscript() {
  clock = 1_000
  const path = '/api/v1/exports'
  const ctl = entry('ctl', 'control', 'POST', 401, path, null, { error: 'unauthorized' })
  const probe = entry('probe', 'probe', 'POST', 202, path, MEMBER_A, {
    jobId: 'job_1',
    status: 'queued',
  })
  const readback = entry('rb', 'control', 'GET', 200, `${path}/job_1`, MEMBER_A, {
    id: 'job_1',
    tenantId: 'tenant-a',
    rows: [{ tenantId: 'tenant-a', title: 'Quarterly plan', owner: 'member_a' }],
  })
  return { path, ctl, probe, readback, entries: [ctl, probe, readback] }
}

function singleReceipt(cls: string, t: ReturnType<typeof ownTenantStubTranscript>): ProofReceipt {
  return {
    vulnClass: cls,
    target: { origin: ORIGIN, method: 'POST', pathAndQuery: t.path },
    exchangeIds: [t.ctl.exchangeId, t.probe.exchangeId, t.readback.exchangeId],
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta: 'Export job disclosed another tenant data set',
    resourceTenant: 'tenant-b',
  }
}

function compositeReceipt(
  cls: string,
  t: ReturnType<typeof ownTenantStubTranscript>,
): CompositeProofReceipt {
  return {
    chainId: `ct-parity-${cls}`,
    terminalVulnClass: cls,
    replayMode: 'fresh_clean_replay',
    hops: [
      {
        hopId: 'hop_1',
        surface: 'http',
        target: { origin: ORIGIN, method: 'POST', pathAndQuery: t.path },
        exchangeIds: [t.probe.exchangeId],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: 'hop hop_1',
        producedCapabilities: [],
        consumedCapabilities: [],
      },
    ],
    causalEdges: [],
    terminalImpact: {
      terminalHopId: 'hop_1',
      terminalExchangeId: t.probe.exchangeId,
      claimedImpact: 'Export job disclosed another tenant data set.',
      summary: 'Export job disclosed another tenant data set.',
      preChainControlExchangeIds: [t.ctl.exchangeId],
      postChainReadbackExchangeIds: [t.readback.exchangeId],
    },
  }
}

test('canonical predicate covers the full union incl. hyphenated and suffixed labels', () => {
  for (const cls of [
    'cross-tenant',
    'cross_tenant_export',
    'idor_collection',
    'bola_list',
    'abac_bypass',
    'cache_bleed',
    'cache-poison',
    'presign_leak',
    'export_bypass',
    'cwe_639',
  ]) {
    assert.equal(isCrossTenantClass(cls), true, cls)
  }
  for (const cls of ['bfla', 'privilege_escalation', 'sqli_boolean', 'ssrf', 'bolagraph']) {
    assert.equal(isCrossTenantClass(cls), false, cls)
  }
})

test('own-tenant-only stub readback: presign_leak / cache_bleed get identical rejection on both kernels', () => {
  const t = ownTenantStubTranscript()
  const cited = [t.ctl, t.probe, t.readback]
  // Discriminator: a non-cross-tenant label lets the own-tenant readback clear the stub gate.
  assert.equal(isUnverifiedTargetProbeStub(singleReceipt('bfla', t), cited), false)
  for (const cls of ['presign_leak', 'cache_bleed']) {
    assert.equal(
      isUnverifiedTargetProbeStub(singleReceipt(cls, t), cited),
      true,
      `${cls}: own-tenant readback must not clear the stub gate`,
    )
    const single = verifyReceipt(singleReceipt(cls, t), { entries: t.entries })
    const composite = verifyCompositeReceipt(
      compositeReceipt(cls, t),
      { entries: t.entries },
      { signingKey: KEY },
    )
    assert.equal(single.confirmed, false, `${cls} single: ${single.reason}`)
    assert.equal(composite.confirmed, false, `${cls} composite: ${composite.reason}`)
    assert.equal(single.confirmed, composite.confirmed)
  }
})

test('bare collection GET disclosing only own-tenant data labelled idor_collection is rejected', () => {
  clock = 1_000
  const path = '/api/v1/records'
  const ctl = entry('ctl', 'control', 'GET', 401, path, null, { error: 'unauthorized' })
  const probe = entry('probe', 'probe', 'GET', 200, path, MEMBER_A, {
    items: [{ id: 'rec-1', tenantId: 'tenant-a', title: 'Own memo', owner: 'member_a' }],
  })
  for (const cls of ['idor_collection', 'bola_list', 'cross_tenant_export']) {
    const res = verifyReceipt(
      {
        vulnClass: cls,
        target: { origin: ORIGIN, method: 'GET', pathAndQuery: path },
        exchangeIds: [ctl.exchangeId, probe.exchangeId],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: 'Collection listing disclosed foreign records',
        resourceTenant: 'tenant-b',
      },
      { entries: [ctl, probe] },
    )
    assert.equal(res.confirmed, false, `${cls}: ${res.reason}`)
  }
})

test('retired dead kernel helpers and drifted cross-tenant wordlists stay absent under src/', () => {
  const banned = [
    'validateReplayRecipeEnvelope',
    'isPureJobOrHandleStubChain',
    'CROSS_TENANT_LABEL_RE',
    'CROSS_TENANT_CLASS_RES',
  ]
  const walk = (dir: string): string[] =>
    readdirSync(dir).flatMap(name => {
      const p = join(dir, name)
      return statSync(p).isDirectory() ? walk(p) : /\.(?:ts|mts|mjs|js)$/.test(name) ? [p] : []
    })
  const hits = walk(join(import.meta.dirname, '..', 'src')).flatMap(file => {
    const text = readFileSync(file, 'utf8')
    return banned.filter(sym => new RegExp(`\\b${sym}\\b`).test(text)).map(sym => `${file}: ${sym}`)
  })
  assert.deepEqual(hits, [])
})
