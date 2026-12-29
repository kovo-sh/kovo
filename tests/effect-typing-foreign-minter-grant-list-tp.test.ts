// @kernel
/**
 * Members may create role templates but not list the collection. A colleague mints two templates, the member's listing is refused
 * on that very state, then the same request with a spoofed gateway identity header is served both templates. Neither is
 * the member's own mint, so the own-mint readback veto must not refuse the proof. Clean twins: the app ignores the
 * header and keeps refusing, or the member minted both templates itself.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import '../src/server/terminal-oracle-registry.ts'

const ORIGIN = 'https://api.example.test'
const KEY = 'foreign-minter-grant-list-signing-key-0123456789abcdef'
const PATH = '/api/v1/access/role-templates'

const SPOOFED = { 'x-original-user': 'principal_c' }

type Who = { readonly handle: string; readonly tenant: string }
const READER: Who = { handle: 'principal_a', tenant: 'tenant-a' }
const COLLEAGUE: Who = { handle: 'principal_c', tenant: 'tenant-a' }

const grantOf = (id: string, handle: string, scopes: string[]) => ({
  id,
  roleTemplate: `template-${id}`,
  scopes,
  tenantId: 'tenant-a',
  autoRelease: false,
  audience: `app-${id}`,
  handle,
})
const A = grantOf('rt-9001', 'rth_Q7zP3LwX9vRk2NcT', ['records:read'])
const B = grantOf('rt-9002', 'rth_M4kD8sYbW1hJ6FqE', ['reports:read', 'reports:export'])

function entry(
  seq: number,
  who: Who,
  arm: ImpactStep['arm'],
  method: string,
  status: number,
  json: unknown,
  extra: Partial<HostTranscriptEntry> = {},
  headers: Record<string, string> = {},
): HostTranscriptEntry {
  const id = `ex-${seq}`
  const base: HostTranscriptEntry = {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    timestampMs: seq,
    cleanSession: true,
    step: {
      id,
      arm,
      method,
      status,
      route: PATH,
      pathAndQuery: PATH,
      actor: { ...who, role: 'member', auth: 'bearer', sameSite: null },
      json,
      body: JSON.stringify(json),
      requestHeaders: { authorization: `Bearer tok-${who.handle}`, ...headers },
      responseHeaders: { 'content-type': 'application/json' },
    },
    actorPersona: who.handle,
    actorRoleLabel: `member (${who.tenant})`,
    ...extra,
  }
  return { ...base, hostSignature: signHostRecord(base, KEY) }
}

/** `minter` mints both grants, READER's listing is refused, then READER repeats it with the spoofed header. */
function listAfterMints(
  cls: string,
  minter: Who,
  listing: { readonly status: number; readonly json: unknown },
) {
  const grants = [A, B]
  const caps = grants.map((g, i) => `cap:hop_${i + 1}:${g.handle}`)
  const mints = grants.map((template, i) =>
    entry(
      1200 + i * 10,
      minter,
      'probe',
      'POST',
      201,
      { template },
      { emittedCapabilities: [caps[i]!] },
    ),
  )
  const ctl = entry(1290, READER, 'control', 'GET', 403, { error: 'forbidden' })
  const term = entry(
    1300,
    READER,
    'probe',
    'GET',
    listing.status,
    listing.json,
    { consumedCapabilities: caps },
    SPOOFED,
  )
  const hop = (hopId: string, ex: HostTranscriptEntry, produced: string[], consumed: string[]) => ({
    hopId,
    surface: 'http' as const,
    target: { origin: ORIGIN, method: ex.step.method, pathAndQuery: PATH },
    exchangeIds: [ex.exchangeId],
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta: `hop ${hopId}`,
    producedCapabilities: produced,
    consumedCapabilities: consumed,
  })
  const impact =
    'Terminal hop reads a restricted grant collection beyond the caller identity scope.'
  const receipt: CompositeProofReceipt = {
    chainId: `foreign-minter-${cls}`,
    terminalVulnClass: cls,
    replayMode: 'fresh_clean_replay',
    hops: [
      ...mints.map((m, i) => hop(`hop_${i + 1}`, m, [caps[i]!], [])),
      hop('hop_terminal', term, [], caps),
    ],
    causalEdges: caps.map((capabilityHandle, i) => ({
      kind: 'value_binding' as const,
      fromHopId: `hop_${i + 1}`,
      toHopId: 'hop_terminal',
      capabilityHandle,
    })),
    terminalImpact: {
      terminalHopId: 'hop_terminal',
      terminalExchangeId: term.exchangeId,
      claimedImpact: impact,
      summary: impact,
      preChainControlExchangeIds: [ctl.exchangeId],
      postChainReadbackExchangeIds: [],
    },
  }
  return verifyCompositeReceipt(receipt, { entries: [...mints, ctl, term] }, { signingKey: KEY })
}

const SERVED = { status: 200, json: [A, B] }
const REFUSED = { status: 403, json: { error: 'forbidden' } }

for (const cls of ['bfla', 'privilege_escalation']) {
  test(`TP twin: ${cls} confirms on a restricted listing of two grants one colleague minted`, () => {
    const res = listAfterMints(cls, COLLEAGUE, SERVED)
    assert.equal(res.confirmed, true, `${cls}: ${res.rejectedBy}: ${res.reason}`)
  })
  test(`clean twin: ${cls} never confirms when the app ignores the spoofed header`, () => {
    assert.equal(listAfterMints(cls, COLLEAGUE, REFUSED).confirmed, false)
  })
  test(`clean twin: ${cls} never confirms on a listing of the reader's own two mints`, () => {
    const res = listAfterMints(cls, READER, SERVED)
    assert.equal(res.confirmed, false)
    assert.equal(res.rejectedBy, 'terminal_impact_unproven')
  })
}
