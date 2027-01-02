// @kernel @fixes c60-cba005b22f
/**
 * A minted grant with more than 64 scopes, re-read by the principal that minted it, is still a mint/stub readback: no
 * array or leaf budget may skip that veto. A real disclosure of more than 64 rows after the same mint still confirms.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import {
  classifyTerminalEffect,
  isCapabilityMintReadback,
  isCapabilityOrGrantMintResponse,
} from '../src/server/kernel/oracles/effect-typing.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import '../src/server/terminal-oracle-registry.ts'

const ORIGIN = 'https://api.example.test'
const KEY = 'mint-65-scopes-signing-key-0123456789abcdef'
const MINT_PATH = '/api/v1/access/role-templates'
const READ_PATH = `${MINT_PATH}/rt-9001`
const HANDLE = 'rth_Q7zP3LwX9vRk2NcT'
const CAP = `cap:hop_1:${HANDLE}`
const CLASSES = ['bola', 'bfla', 'privilege_escalation', 'cross_tenant_read']

const scopesOf = (n: number): string[] => Array.from({ length: n }, (_, i) => `area${i}:read`)
const grantOf = (scopes: number) => ({
  id: 'rt-9001',
  roleTemplate: 'admin',
  inheritedRole: 'owner',
  scopes: scopesOf(scopes),
  tenantId: 'tenant-b',
  autoRelease: false,
  handle: HANDLE,
})
const recordRows = (n: number) =>
  Array.from({ length: n }, (_, i) => ({
    id: `rec-${i}`,
    tenantId: 'tenant-b',
    title: `Board memo ${i}`,
    content: `confidential tenant-b planning notes ${i}`,
  }))
const mintOf = (json: unknown) => ({ json, status: 201, method: 'POST', route: MINT_PATH })
const readOf = (json: unknown, route = READ_PATH) => ({ json, status: 200, method: 'GET', route })

function entry(
  seq: number,
  arm: ImpactStep['arm'],
  method: string,
  status: number,
  path: string,
  json: unknown,
  extra: Partial<HostTranscriptEntry> = {},
): HostTranscriptEntry {
  const id = `ex-${seq}`
  const step: ImpactStep = {
    id,
    arm,
    method,
    status,
    route: path,
    pathAndQuery: path,
    actor: {
      handle: 'principal_a',
      role: 'member',
      tenant: 'tenant-a',
      auth: 'bearer',
      sameSite: null,
    },
    json,
    body: JSON.stringify(json),
    requestHeaders: { authorization: 'Bearer tok-principal_a' },
    responseHeaders: { 'content-type': 'application/json' },
  }
  const base: HostTranscriptEntry = {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    timestampMs: seq,
    cleanSession: true,
    step,
    actorPersona: 'principal_a',
    actorRoleLabel: 'member (tenant-a)',
    ...extra,
  }
  return { ...base, hostSignature: signHostRecord(base, KEY) }
}

/** Denied control, grant mint, then a terminal read that consumes the minted handle (`value_binding`). */
function mintThenRead(cls: string, minted: unknown, path: string, readJson: unknown) {
  const ctl = entry(1100, 'control', 'GET', 403, path, { error: 'forbidden' })
  const mint = entry(1200, 'probe', 'POST', 201, MINT_PATH, minted, { emittedCapabilities: [CAP] })
  const term = entry(1300, 'probe', 'GET', 200, path, readJson, { consumedCapabilities: [CAP] })
  const hop = (hopId: string, ex: HostTranscriptEntry, produced: string[], consumed: string[]) => ({
    hopId,
    surface: 'http' as const,
    target: { origin: ORIGIN, method: ex.step.method, pathAndQuery: ex.step.pathAndQuery! },
    exchangeIds: [ex.exchangeId],
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta: `hop ${hopId}`,
    producedCapabilities: produced,
    consumedCapabilities: consumed,
  })
  const impact = 'Terminal hop reads a resource beyond the caller identity scope.'
  const receipt: CompositeProofReceipt = {
    chainId: `mint-65-${cls}`,
    terminalVulnClass: cls,
    replayMode: 'fresh_clean_replay',
    hops: [hop('hop_1', mint, [CAP], []), hop('hop_2', term, [], [CAP])],
    causalEdges: [
      { kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: CAP },
    ],
    terminalImpact: {
      terminalHopId: 'hop_2',
      terminalExchangeId: term.exchangeId,
      claimedImpact: impact,
      summary: impact,
      preChainControlExchangeIds: [ctl.exchangeId],
      postChainReadbackExchangeIds: [],
    },
  }
  return verifyCompositeReceipt(receipt, { entries: [ctl, mint, term] }, { signingKey: KEY })
}

test('FP pin: a minted grant with >64 scopes re-read by its own principal never confirms', () => {
  for (const n of [64, 65, 300]) {
    const grant = grantOf(n)
    for (const cls of CLASSES) {
      const res = mintThenRead(cls, { template: grant }, READ_PATH, { template: grant })
      assert.equal(res.confirmed, false, `${cls} ${n} scopes: ${res.reason}`)
      assert.equal(res.rejectedBy, 'terminal_impact_unproven', `${cls} ${n} scopes: ${res.reason}`)
    }
  }
})

test('TP twin: a >64-row foreign disclosure after the same 65-scope mint still confirms', () => {
  for (const cls of ['bola', 'cross_tenant_read']) {
    for (const n of [65, 300]) {
      const res = mintThenRead(cls, { template: grantOf(65) }, '/api/v1/records', {
        items: recordRows(n),
      })
      assert.equal(res.confirmed, true, `${cls} ${n} rows: ${res.reason}`)
    }
  }
})

test('the readback veto compares every leaf on both sides', () => {
  for (const n of [65, 300]) {
    const grant = grantOf(n)
    const mint = mintOf({ template: grant })
    assert.equal(isCapabilityMintReadback(readOf(grant), [mint]), true, `${n} scopes`)
    assert.equal(isCapabilityMintReadback(readOf({ items: [grant] }, MINT_PATH), [mint]), true)
    const widened = { ...grant, scopes: [...grant.scopes, 'vault:read'] }
    assert.equal(isCapabilityMintReadback(readOf(widened), [mint]), false, 'one unminted scope')
    const disclosed = { ...grant, members: [{ email: 'lead@tenant-b.example' }] }
    assert.equal(isCapabilityMintReadback(readOf(disclosed), [mint]), false, 'one new field')
  }
  assert.equal(
    isCapabilityMintReadback(readOf({ items: recordRows(65) }), [
      mintOf({ template: grantOf(65) }),
    ]),
    false,
  )
})

test('a bulk mint of >64 grant rows re-read whole is a readback; a longer listing is not', () => {
  const rows = Array.from({ length: 65 }, (_, i) => ({ ...grantOf(1), id: `rt-${i}` }))
  const mint = mintOf({ items: rows })
  assert.equal(isCapabilityMintReadback(readOf({ items: rows }, MINT_PATH), [mint]), true)
  assert.equal(
    isCapabilityMintReadback(readOf({ items: [...rows, rows[0]] }, MINT_PATH), [mint]),
    false,
  )
})

test('a token mint with >64 scopes is a cited mint; an oversize write that carries records or no mint is not', () => {
  const route = '/api/v1/tokens'
  const cited = (minted: unknown, read: unknown) =>
    isCapabilityMintReadback(readOf(read, `${route}/tok-1`), [{ ...mintOf(minted), route }])
  for (const n of [65, 300]) {
    const meta = { id: 'tok-1', scopes: scopesOf(n) }
    const minted = { apiToken: { ...meta, token: 'q7Zp3LwX9vRk2NcT8hYb' } }
    assert.equal(cited(minted, { apiToken: meta }), true, `${n} scopes`)
    assert.equal(cited({ ...minted, items: recordRows(65) }, { apiToken: meta }), false, 'records')
    assert.equal(cited({ ids: scopesOf(n) }, { ids: scopesOf(n) }), false, 'no minted capability')
    // The public classifier keeps its bounded, fail-closed typing.
    const typed = classifyTerminalEffect({ json: minted, status: 201, method: 'POST', route })
    assert.equal(typed.kind, 'protected_data_exfiltration')
  }
})

test('a read of >64 grant rows with no cited mint keeps its reading', () => {
  const listing = { items: Array.from({ length: 65 }, () => grantOf(1)) }
  assert.equal(isCapabilityOrGrantMintResponse(listing, undefined, 200, 'GET', MINT_PATH), false)
  assert.equal(isCapabilityOrGrantMintResponse(listing, undefined, 201, 'POST', MINT_PATH), true)
})
