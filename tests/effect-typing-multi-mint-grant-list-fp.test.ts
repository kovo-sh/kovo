// @kernel
/**
 * A principal that mints two grants in two requests and then lists them sees only its own records: the readback veto
 * counts each listed item against any of that principal's mints. One item no own mint covers still confirms.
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
const KEY = 'multi-mint-grant-list-signing-key-0123456789abcdef'
const MINT_PATH = '/api/v1/access/role-templates'
const CLASSES = ['bola', 'bfla', 'privilege_escalation', 'cross_tenant_read']

type Who = { readonly handle: string; readonly tenant: string }
const CALLER: Who = { handle: 'principal_a', tenant: 'tenant-a' }
const OUTSIDER: Who = { handle: 'principal_b', tenant: 'tenant-b' }

/** `audience` keeps a listing of these out of the grant-metadata allowlist, so only the readback veto can refuse it. */
const grantOf = (id: string, handle: string, scopes: string[]) => ({
  id,
  roleTemplate: `template-${id}`,
  scopes,
  tenantId: 'tenant-b',
  autoRelease: false,
  audience: `app-${id}`,
  handle,
})
const A = grantOf('rt-9001', 'rth_Q7zP3LwX9vRk2NcT', ['records:read'])
const B = grantOf('rt-9002', 'rth_M4kD8sYbW1hJ6FqE', ['reports:read', 'reports:export'])
const C = grantOf('rt-7003', 'rth_X2vG5nTcR0uL9ZpA', ['ledger:read'])
const capOf = (hop: number, grant: typeof A): string => `cap:hop_${hop}:${grant.handle}`
const mintOf = (json: unknown, who?: Who) => ({
  json,
  status: 201,
  method: 'POST',
  route: MINT_PATH,
  ...(who ? { actor: who } : {}),
})
const readOf = (json: unknown) => ({ json, status: 200, method: 'GET', route: MINT_PATH })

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
    actor: { ...CALLER, role: 'member', auth: 'bearer', sameSite: null },
    json,
    body: JSON.stringify(json),
    requestHeaders: { authorization: `Bearer tok-${CALLER.handle}` },
    responseHeaders: { 'content-type': 'application/json' },
  }
  const base: HostTranscriptEntry = {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    timestampMs: seq,
    cleanSession: true,
    step,
    actorPersona: CALLER.handle,
    actorRoleLabel: `member (${CALLER.tenant})`,
    ...extra,
  }
  return { ...base, hostSignature: signHostRecord(base, KEY) }
}

/** Denied control, two mints, then a read that consumes both minted handles. */
function mintTwiceThenRead(cls: string, readJson: unknown) {
  const caps = [capOf(1, A), capOf(2, B)]
  const ctl = entry(1100, 'control', 'GET', 403, MINT_PATH, { error: 'forbidden' })
  const mints = [
    entry(
      1200,
      'probe',
      'POST',
      201,
      MINT_PATH,
      { template: A },
      {
        emittedCapabilities: [caps[0]!],
      },
    ),
    entry(
      1250,
      'probe',
      'POST',
      201,
      MINT_PATH,
      { template: B },
      {
        emittedCapabilities: [caps[1]!],
      },
    ),
  ]
  const term = entry(1300, 'probe', 'GET', 200, MINT_PATH, readJson, {
    consumedCapabilities: caps,
  })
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
    chainId: `multi-mint-${cls}`,
    terminalVulnClass: cls,
    replayMode: 'fresh_clean_replay',
    hops: [
      hop('hop_1', mints[0]!, [caps[0]!], []),
      hop('hop_2', mints[1]!, [caps[1]!], []),
      hop('hop_3', term, [], caps),
    ],
    causalEdges: caps.map((capabilityHandle, i) => ({
      kind: 'value_binding' as const,
      fromHopId: `hop_${i + 1}`,
      toHopId: 'hop_3',
      capabilityHandle,
    })),
    terminalImpact: {
      terminalHopId: 'hop_3',
      terminalExchangeId: term.exchangeId,
      claimedImpact: impact,
      summary: impact,
      preChainControlExchangeIds: [ctl.exchangeId],
      postChainReadbackExchangeIds: [],
    },
  }
  return verifyCompositeReceipt(receipt, { entries: [ctl, ...mints, term] }, { signingKey: KEY })
}

const LISTINGS: readonly (readonly [string, (rows: unknown[]) => unknown])[] = [
  ['root array', rows => rows],
  ['paged items', rows => ({ ok: true, total: rows.length, items: rows })],
  ['shared envelope leaf', rows => ({ tenantId: 'tenant-b', templates: rows })],
  ['edges', rows => ({ data: { page: { edges: rows.map(node => ({ node })) } } })],
]
const MINTS = [mintOf({ template: A }), mintOf({ template: B })]

for (const [label, list] of LISTINGS) {
  test(`the readback veto holds for a ${label} of grants from two mints`, () => {
    assert.equal(isCapabilityMintReadback(readOf(list([A, B])), MINTS), true)
    assert.equal(isCapabilityMintReadback(readOf(list([B, A])), MINTS), true)
  })
  for (const cls of CLASSES)
    test(`FP pin: ${cls} never confirms on a ${label} of the caller's own two grants`, () => {
      const res = mintTwiceThenRead(cls, list([A, B]))
      assert.equal(res.confirmed, false, `${cls}: ${res.reason}`)
      assert.equal(res.rejectedBy, 'terminal_impact_unproven', `${cls}: ${res.reason}`)
    })
  test(`TP twin: a ${label} that also holds an outsider's grant still confirms`, () => {
    for (const rows of [
      [A, B, C],
      [A, C],
      [C, B],
    ])
      assert.equal(isCapabilityMintReadback(readOf(list(rows)), MINTS), false)
    for (const cls of ['bola', 'cross_tenant_read']) {
      const res = mintTwiceThenRead(cls, list([A, B, C]))
      assert.equal(res.confirmed, true, `${cls}: ${res.reason}`)
    }
  })
}

test('leaves of two mints never vouch together for one mixed record', () => {
  const mixed = { ...A, scopes: B.scopes }
  for (const json of [mixed, [mixed], [A, mixed], { ...A, granted: [B] }])
    assert.equal(isCapabilityMintReadback(readOf(json), MINTS), false, JSON.stringify(json))
})

test("TP twin: a grant another principal minted is not the caller's own listing", () => {
  const minted = [mintOf({ template: A }, CALLER), mintOf({ template: C }, OUTSIDER)]
  assert.equal(isCapabilityMintReadback(readOf([A, C]), minted), false)
  const own = [mintOf({ template: A }, CALLER), mintOf({ template: B }, CALLER)]
  assert.equal(isCapabilityMintReadback(readOf([A, B]), own), true)
})

test('a listing of more than 64 grants is a readback only when as many were minted', () => {
  const rows = Array.from({ length: 70 }, (_, i) =>
    grantOf(`rt-${i}`, `rth_${i}`, [`area${i}:read`]),
  )
  const minted = rows.map(template => mintOf({ template }))
  assert.equal(isCapabilityMintReadback(readOf({ items: rows }), minted), true)
  assert.equal(isCapabilityMintReadback(readOf({ items: rows }), minted.slice(1)), false)
  const repeated = Array.from({ length: 70 }, (_, i) => rows[i % 2])
  assert.equal(isCapabilityMintReadback(readOf({ items: repeated }), minted), false)
})

test('a very deep mint and readback are walked without exhausting the stack', () => {
  const nest = (row: unknown): unknown => {
    let out = row
    for (let i = 0; i < 20_000; i++) out = { data: out }
    return out
  }
  assert.equal(isCapabilityMintReadback({ ...readOf(nest(A)) }, [mintOf(nest(A))]), true)
  assert.equal(isCapabilityMintReadback({ ...readOf(nest(C)) }, [mintOf(nest(A))]), false)
})
