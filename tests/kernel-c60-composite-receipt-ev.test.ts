/**
 * C60-1FILE-COMPOSITE-RECEIPT: `composite-receipt.ts` reads request bodies only through SC custody
 * (`impact-step-custody.ts`: wire text first, a record only when it re-serializes losslessly).
 *
 * - Lossless wire decoding: a request body recorded as JSON wire text is walked as its one reading, so a response that
 *   echoes a request value is excluded from the minted outputs (the base kernel walked a string record as one opaque
 *   leaf and credited the echo as server-minted).
 * - Repeated JSON key: no one reading; the anti-reflection exclusion keeps every string literal of the text (a superset
 *   of the parser readings), so the shadowed copy's echo is excluded too.
 * - Lost body (a lossy record with no wire text): no echo can be excluded, so no response leaf of that exchange mints.
 * - Clean twin: the same chain with an ordinary JSON record still confirms.
 *
 * The file has no host-order (`seq`) reads: its ordering is host timestamps, so there is no straddle ordering to pin.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import {
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { buildCompositeVerifyOptionsFromGrant } from '../src/server/verify/replay/composite-grant-helpers.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'
import '../src/server/terminal-oracle-registry.ts'

const SIGNING_KEY = 'c60-composite-receipt-ev-signing-key-13579'
const ORIGIN = 'http://127.0.0.1:4410'
const TWIN = 'kern-2persona-victim-setup-read-idor-tp'
const PIN = 'r305-c60-composite-receipt-ev-echo-mint-fp'
const WS_PIN = 'r305-c60-composite-receipt-ws-joined-frames-echo-fp'

interface Persona {
  handle: string
  roleLabel: string
  role: ImpactStep['actor']['role']
  tenant: string
  headerName: string
  headerValue: string
}
interface Exchange {
  id: string
  arm: ImpactStep['arm']
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  requestJson?: unknown
  requestBody?: string
  responseHeaders?: Record<string, string>
  body: string
}
interface Case {
  personas: Persona[]
  exchanges: Exchange[]
  expected: { confirmed: boolean }
  composite: {
    chainId: string
    terminalVulnClass: CompositeProofReceipt['terminalVulnClass']
    attackerPersonas: string[]
    claimedDelta: string
    causalEdges: CompositeProofReceipt['causalEdges']
  }
}

const load = (id: string): Case =>
  JSON.parse(
    readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${id}.json`), 'utf8'),
  ) as Case

const withSetupBody = (c: Case, requestJson: unknown, requestBody?: string): Case => ({
  ...c,
  exchanges: c.exchanges.map(e =>
    e.id === 'hop1_ex'
      ? { ...e, requestJson, ...(requestBody !== undefined ? { requestBody } : {}) }
      : e,
  ),
})

/** The 2-hop victim-setup chain (hop1_ex -> hop2_ctl + hop2_prb), host-signed as the parity pin builds it. */
function verify(c: Case): { confirmed: boolean; failedStage?: string; reason: string } {
  const byHandle = new Map(c.personas.map(p => [p.handle, p]))
  let ts = 1_700_000_000_000
  const entries: HostTranscriptEntry[] = c.exchanges.map((ex, i) => {
    ts += 250
    const p = ex.persona ? byHandle.get(ex.persona) : undefined
    const step: ImpactStep = {
      id: ex.id,
      arm: ex.arm,
      method: ex.method,
      route: ex.pathAndQuery.split('?')[0] ?? '/',
      pathAndQuery: ex.pathAndQuery,
      status: ex.status,
      actor: {
        handle: p?.handle ?? null,
        role: p?.role ?? null,
        tenant: p?.tenant ?? null,
        auth: p ? 'bearer' : 'unknown',
        sameSite: null,
      },
      json: JSON.parse(ex.body) as unknown,
      body: ex.body,
      ...(ex.requestJson !== undefined ? { requestJson: ex.requestJson } : {}),
      ...(ex.requestBody !== undefined ? { requestBody: ex.requestBody } : {}),
      requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
      ...(ex.responseHeaders ? { responseHeaders: ex.responseHeaders } : {}),
    }
    const base: HostTranscriptEntry = {
      exchangeId: ex.id,
      step,
      seq: i + 1,
      origin: ORIGIN,
      timestampMs: ts,
      actorPersona: p?.handle ?? null,
      actorRoleLabel: p?.roleLabel ?? null,
      cleanSession: true,
    }
    return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
  })
  const ex = (id: string) => c.exchanges.find(e => e.id === id)!
  const hop = (hopId: string, t: Exchange, exchangeIds: string[], claimedDelta: string) => ({
    hopId,
    surface: 'http' as const,
    exchangeIds,
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta,
    target: { origin: ORIGIN, method: t.method, pathAndQuery: t.pathAndQuery },
    producedCapabilities: [],
    consumedCapabilities: [],
  })
  const comp = c.composite
  const receipt: CompositeProofReceipt = {
    chainId: comp.chainId,
    terminalVulnClass: comp.terminalVulnClass,
    replayMode: 'fresh_clean_replay',
    hops: [
      hop('hop_1', ex('hop1_ex'), ['hop1_ex'], 'Minted cross-tenant capability handle.'),
      hop('hop_2', ex('hop2_prb'), ['hop2_ctl', 'hop2_prb'], comp.claimedDelta),
    ],
    causalEdges: comp.causalEdges,
    terminalImpact: {
      terminalHopId: 'hop_2',
      terminalExchangeId: 'hop2_prb',
      claimedImpact: comp.claimedDelta,
      summary: comp.claimedDelta,
      preChainControlExchangeIds: ['hop2_ctl'],
      postChainReadbackExchangeIds: [],
    },
  }
  const grant = makeLabGrant(ORIGIN, {
    tier: 3,
    personas: new Map(
      c.personas.map((p, idx) => [
        p.handle,
        {
          id: `persona-${idx}-${p.handle}`,
          handle: p.handle,
          roleLabel: p.roleLabel,
          originAllowlist: [ORIGIN],
          authKind: 'bearer' as const,
          headerName: p.headerName,
          secret: p.headerValue.replace(/^Bearer\s+/i, ''),
          canaryMarkers: [],
        },
      ]),
    ),
  })
  const hostOpts = buildCompositeVerifyOptionsFromGrant(grant)
  const res = verifyCompositeReceipt(
    receipt,
    { entries },
    {
      ...(hostOpts?.accountAliases ? hostOpts : {}),
      signingKey: SIGNING_KEY,
      attackerPersonas: comp.attackerPersonas,
    },
  )
  return { confirmed: res.confirmed, failedStage: res.failedStage, reason: res.reason }
}

test('C60 composite-receipt clean twin: an ordinary JSON setup record still confirms the chain', () => {
  const twin = load(TWIN)
  assert.equal(twin.expected.confirmed, true)
  assert.equal(verify(twin).confirmed, true, verify(twin).reason)
})

test('C60 composite-receipt lossless wire decoding: a JSON-text setup body that the response echoes mints nothing', () => {
  const echo = withSetupBody(load(TWIN), '{"id":"note_9f4c2a","title":"Private diary"}')
  const v = verify(echo)
  assert.equal(v.confirmed, false)
  assert.equal(v.failedStage, 'edge_binding')
  // The same text with a value the response never echoes keeps the minted id (no over-exclusion).
  const plain = withSetupBody(load(TWIN), '{"title":"Private diary","content":"notes"}')
  assert.equal(verify(plain).confirmed, true, verify(plain).reason)
})

test('C60 composite-receipt repeated JSON key: the shadowed copy echo is excluded (rejecting FP pin)', () => {
  const pin = load(PIN)
  assert.equal(pin.expected.confirmed, false)
  const v = verify(pin)
  assert.equal(v.confirmed, false)
  assert.equal(v.failedStage, 'edge_binding')
  // Last-wins alone would read the decoy: the echoed id lives only in the first (shadowed) copy.
  const setup = pin.exchanges.find(e => e.id === 'hop1_ex')!.requestJson as string
  assert.equal((JSON.parse(setup) as { id: string }).id, 'note_decoy_77')
})

test('C60 composite-receipt lost body: a lossy setup record with no wire text excludes nothing, so nothing mints', () => {
  const lossy = withSetupBody(load(TWIN), { title: 'Private diary', counter: 2 ** 53 + 2 })
  const v = verify(lossy)
  assert.equal(v.confirmed, false)
  assert.equal(v.failedStage, 'edge_binding')
  const safe = withSetupBody(load(TWIN), { title: 'Private diary', counter: 2 ** 53 - 1 })
  assert.equal(verify(safe).confirmed, true, verify(safe).reason)
})

test('C60 composite-receipt R3-05: newline-joined WS frame text keeps its frames in the echo exclusion', () => {
  // The live kovo.ws record: `requestBody` is the newline-joined frame text (wire text, read first by SC custody, no
  // single JSON reading) beside the decoded `{ frames }` record. The echoed frame value must stay excluded.
  const f1 = { op: 'create', id: 'note_9f4c2a', title: 'Private diary' }
  const ping = { op: 'ping' }
  const live = withSetupBody(
    load(TWIN),
    { frames: [f1, ping] },
    `${JSON.stringify(f1)}\n${JSON.stringify(ping)}`,
  )
  const v = verify(live)
  assert.equal(v.confirmed, false)
  assert.equal(v.failedStage, 'edge_binding')
  const pin = load(WS_PIN)
  assert.equal(pin.expected.confirmed, false)
  assert.equal(verify(pin).failedStage, 'edge_binding')
  // Clean twin: frames that never carry the echoed id keep the minted id (no over-exclusion).
  const g1 = { op: 'create', title: 'Private diary' }
  const twin = withSetupBody(
    load(TWIN),
    { frames: [g1, ping] },
    `${JSON.stringify(g1)}\n${JSON.stringify(ping)}`,
  )
  assert.equal(verify(twin).confirmed, true, verify(twin).reason)
})
