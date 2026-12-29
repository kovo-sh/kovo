// @kernel
/**
 * A minted grant re-read by the principal that minted it is still a mint readback when the app nests it in a deep
 * response envelope: walk depth must not lift that veto. A real disclosure in the same envelope still confirms.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import { isCapabilityMintReadback } from '../src/server/kernel/oracles/effect-typing.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import '../src/server/terminal-oracle-registry.ts'

const ORIGIN = 'https://api.example.test'
const KEY = 'mint-deep-envelope-signing-key-0123456789abcdef'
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
    chainId: `mint-deep-${cls}`,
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

/** `scopes[]` elements sit at depth 6 in `page` (walked whole) and depth 7 in `deep`. */
const page = (row: unknown) => ({ result: { page: { items: [row] } } })
const deep = (row: unknown) => ({ data: page(row) })
const grant = grantOf(2)

test('control: the re-read grant in a shallower envelope never confirms', () => {
  for (const body of [{ template: grant }, page(grant)]) {
    assert.equal(isCapabilityMintReadback(readOf(body), [mintOf({ template: grant })]), true)
    for (const cls of CLASSES) {
      const res = mintThenRead(cls, { template: grant }, READ_PATH, body)
      assert.equal(res.confirmed, false, `${cls}: ${res.reason}`)
      assert.equal(res.rejectedBy, 'terminal_impact_unproven', `${cls}: ${res.reason}`)
    }
  }
})

test('the readback veto holds when the minted grant is nested past depth 6', () => {
  assert.equal(isCapabilityMintReadback(readOf(deep(grant)), [mintOf({ template: grant })]), true)
})

for (const cls of CLASSES)
  test(`FP pin: ${cls} never confirms on the minted grant re-read in a deep envelope`, () => {
    const res = mintThenRead(cls, { template: grant }, READ_PATH, deep(grant))
    assert.equal(res.confirmed, false, `${cls}: ${res.reason}`)
    assert.equal(res.rejectedBy, 'terminal_impact_unproven', `${cls}: ${res.reason}`)
  })

test('TP twin: foreign records in the same deep envelope still confirm', () => {
  const widened = { ...grant, scopes: [...grant.scopes, 'vault:read'] }
  assert.equal(
    isCapabilityMintReadback(readOf(deep(widened)), [mintOf({ template: grant })]),
    false,
  )
  for (const cls of ['bola', 'cross_tenant_read']) {
    const body = { data: { result: { page: { items: recordRows(3) } } } }
    const res = mintThenRead(cls, { template: grant }, '/api/v1/records', body)
    assert.equal(res.confirmed, true, `${cls}: ${res.reason}`)
  }
})
