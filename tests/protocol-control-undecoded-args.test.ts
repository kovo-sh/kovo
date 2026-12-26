// @kernel
/**
 * A refused control binds a tRPC / JSON-RPC terminal through the codec's decoded arguments, so a request whose arguments
 * the codec dropped or cut must bind nothing: two dropped argument lists read as two equal `{}` maps while the calls name
 * different objects. A call that carries no argument decodes cleanly and still binds.
 *
 * The end-to-end cases replay the corpus chain of `fp-protocol-undecoded-args-jsonrpc-scalar`: user_a creates a note,
 * user_b's refused control and served probe call one JSON-RPC method, and user_a's bracketed readback differs.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import '../src/server/terminal-oracle-registry.ts'
import {
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type HostSignedTranscript,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import * as codec from '../src/server/kernel/support/protocol-entry-codec.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'

const ORIGIN = 'https://app-a.test'
const SIGNING_KEY = 'protocol-control-undecoded-args-key-0123456789'
const SCALAR_PIN = 'fp-protocol-undecoded-args-jsonrpc-scalar'
const POSITIONAL_PIN = 'fp-protocol-undecoded-args-jsonrpc-positional'
const DECODED_TWIN = 'fp-protocol-undecoded-args-decoded-twin-tp'
const VICTIM_NOTE = 'note_7e3b1d'
const UNRELATED = 'workspace-settings'

interface PinCase {
  readonly personas: ReadonlyArray<{
    readonly handle: string
    readonly roleLabel: string
    readonly role: 'member'
    readonly tenant: string
    readonly headerName: string
    readonly headerValue: string
  }>
  readonly composite: {
    readonly chainId: string
    readonly terminalVulnClass: string
    readonly attackerPersonas: string[]
    readonly terminalExchangeId: string
    readonly preChainControlIds: string[]
    readonly postChainReadbackIds: string[]
    readonly claimedDelta: string
    readonly causalEdges: CompositeProofReceipt['causalEdges']
  }
  readonly exchanges: ReadonlyArray<{
    readonly id: string
    readonly arm: ImpactStep['arm']
    readonly method: string
    readonly pathAndQuery: string
    readonly persona: string
    readonly requestJson: unknown
    readonly status: number
    readonly responseHeaders: Record<string, string>
    readonly body: string
  }>
}

const readPin = (id: string): PinCase =>
  JSON.parse(readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'))

/** One JSON-RPC call of the chain's method; `params` absent when undefined. */
const rpc = (params?: unknown): Record<string, unknown> => ({
  jsonrpc: '2.0',
  id: 1,
  method: 'note.archive',
  ...(params === undefined ? {} : { params }),
})
const positional = (id: string, before: number): unknown[] => [
  ...Array.from({ length: before }, () => false),
  id,
]

/** Verify the pin's chain; `calls` replaces the control's and the probe's recorded request. */
function verifyPin(pin: PinCase, calls?: { readonly control: unknown; readonly probe: unknown }) {
  const c = pin.composite
  const entries = pin.exchanges.map((ex, i): HostTranscriptEntry => {
    const p = pin.personas.find(q => q.handle === ex.persona)!
    const isControl = c.preChainControlIds.includes(ex.id)
    const isProbe = ex.id === c.terminalExchangeId
    const step: ImpactStep = {
      id: ex.id,
      arm: ex.arm,
      method: ex.method,
      status: ex.status,
      route: ex.pathAndQuery,
      pathAndQuery: ex.pathAndQuery,
      actor: { handle: p.handle, role: p.role, tenant: p.tenant, auth: 'bearer', sameSite: null },
      json: JSON.parse(ex.body),
      body: ex.body,
      requestJson:
        calls && isControl ? calls.control : calls && isProbe ? calls.probe : ex.requestJson,
      requestHeaders: { [p.headerName]: p.headerValue },
      responseHeaders: ex.responseHeaders,
    }
    const base: HostTranscriptEntry = {
      exchangeId: ex.id,
      step,
      seq: i + 1,
      origin: ORIGIN,
      timestampMs: 1_700_000_000_000 + i * 250,
      actorPersona: p.handle,
      actorRoleLabel: p.roleLabel,
      cleanSession: true,
    }
    return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
  })
  const hop = (hopId: string, exchangeId: string): CompositeProofReceipt['hops'][number] => {
    const { method, pathAndQuery } = pin.exchanges.find(e => e.id === exchangeId)!
    return {
      hopId,
      surface: 'http',
      target: { origin: ORIGIN, method, pathAndQuery },
      exchangeIds: [exchangeId],
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta: c.claimedDelta,
      producedCapabilities: [],
      consumedCapabilities: [],
    }
  }
  const receipt: CompositeProofReceipt = {
    chainId: c.chainId,
    terminalVulnClass: c.terminalVulnClass,
    hops: [hop('hop_1', 'hop1_ex'), hop('hop_2', c.terminalExchangeId)],
    causalEdges: c.causalEdges,
    terminalImpact: {
      terminalHopId: 'hop_2',
      terminalExchangeId: c.terminalExchangeId,
      claimedImpact: c.claimedDelta,
      summary: c.claimedDelta,
      preChainControlExchangeIds: c.preChainControlIds,
      postChainReadbackExchangeIds: c.postChainReadbackIds,
    },
    replayMode: 'fresh_clean_replay',
  }
  const transcript: HostSignedTranscript = { entries }
  return verifyCompositeReceipt(receipt, transcript, {
    signingKey: SIGNING_KEY,
    factLog: HostFactLog.fromTranscript(transcript),
    attackerPersonas: c.attackerPersonas,
  })
}

interface Call {
  readonly method?: string
  readonly path: string
  readonly headers?: Record<string, string>
  readonly body?: string
}
function entryOf(id: string, call: Call): HostTranscriptEntry {
  const method = call.method ?? 'POST'
  const step: ImpactStep = {
    id,
    arm: 'control',
    method,
    status: 200,
    route: call.path,
    pathAndQuery: call.path,
    actor: { handle: 'user_b', role: 'member', tenant: 'tenant_b', auth: 'bearer', sameSite: null },
    requestHeaders: { 'content-type': 'application/json', ...call.headers },
    ...(call.body === undefined ? {} : { requestBody: call.body }),
  }
  return { exchangeId: id, step, seq: 1, origin: ORIGIN, timestampMs: 1_700_000_000_000 }
}
function match(control: Call, probe: Call) {
  const [c, p] = [entryOf('ctl', control), entryOf('prb', probe)]
  const [cReq, pReq] = [codec.decodeEntryRequest(c), codec.decodeEntryRequest(p)]
  assert.equal(cReq.operationKey, pReq.operationKey, 'both calls name one operation')
  return { ...codec.protocolControlArgsMatch(c, p, cReq, pReq), transport: pReq.transport }
}

const rpcCall = (params?: unknown): Call => ({ path: '/rpc', body: JSON.stringify(rpc(params)) })
const rpcBatch = (...params: unknown[]): Call => ({
  path: '/rpc',
  body: JSON.stringify(params.map(p => rpc(p))),
})
const trpcMultipart = (id: string): Call => ({
  path: '/api/trpc/note.archive',
  headers: { 'content-type': 'multipart/form-data; boundary=b1' },
  body: `--b1\r\nContent-Disposition: form-data; name="id"\r\n\r\n${id}\r\n--b1--\r\n`,
})
const trpcForm = (id: string): Call => ({
  path: '/api/trpc/note.archive',
  headers: { 'content-type': 'application/x-www-form-urlencoded' },
  body: `id=${id}`,
})
const trpcGet = (query: string): Call => ({ method: 'GET', path: `/api/trpc/note.get${query}` })

/** Shape name, transport, the call naming one object, and the same operation called without an argument. */
type UndecodedShape = readonly [string, 'trpc' | 'jsonrpc', (id: string) => Call, Call]
const TRPC_BARE: Call = { path: '/api/trpc/note.archive' }
const UNDECODED: readonly UndecodedShape[] = [
  ['multipart tRPC', 'trpc', trpcMultipart, TRPC_BARE],
  ['form-encoded tRPC', 'trpc', trpcForm, TRPC_BARE],
  ['tRPC GET with a malformed input', 'trpc', id => trpcGet(`?input=${id}`), trpcGet('')],
  ['tRPC GET naming the object beside its input', 'trpc', id => trpcGet(`?id=${id}`), trpcGet('')],
  ['scalar JSON-RPC params', 'jsonrpc', id => rpcCall(id), rpcCall()],
  [
    'JSON-RPC positional params past the decode bound',
    'jsonrpc',
    id => rpcCall(positional(id, 32)),
    rpcCall(),
  ],
  [
    'a JSON-RPC batch with one scalar member',
    'jsonrpc',
    id => rpcBatch({ tab: 'all' }, id),
    rpcBatch({ tab: 'all' }, undefined),
  ],
]

for (const [name, transport, call, bare] of UNDECODED) {
  test(`FP: ${name} binds neither a different object nor an argumentless call`, () => {
    const refused = { matched: false, isSibling: false, transport }
    assert.deepEqual(match(call(UNRELATED), call(VICTIM_NOTE)), refused)
    assert.deepEqual(match(bare, call(VICTIM_NOTE)), refused)
    assert.deepEqual(match(call(VICTIM_NOTE), bare), refused)
  })
}

test('TP twin: decoded matching control arguments bind, and argumentless calls stay argumentless', () => {
  const trpcPost = (body?: string): Call => ({ path: '/api/trpc/note.archive', body })
  const input = encodeURIComponent(JSON.stringify({ json: { id: VICTIM_NOTE } }))
  const same: ReadonlyArray<readonly [string, Call]> = [
    ['JSON-RPC named params', rpcCall({ id: VICTIM_NOTE })],
    ['JSON-RPC positional params at the decode bound', rpcCall(positional(VICTIM_NOTE, 31))],
    ['JSON-RPC batch', rpcBatch({ id: VICTIM_NOTE }, [VICTIM_NOTE])],
    ['JSON-RPC without params', rpcCall()],
    ['JSON-RPC null params', rpcCall(null)],
    ['JSON-RPC empty params', rpcCall([])],
    ['tRPC JSON input', trpcPost(JSON.stringify({ id: VICTIM_NOTE }))],
    ['tRPC bare scalar input', trpcPost(JSON.stringify(VICTIM_NOTE))],
    ['tRPC without a body', trpcPost()],
    ['tRPC empty input', trpcPost('{}')],
    ['tRPC GET input', trpcGet(`?input=${input}`)],
    ['tRPC GET without input', trpcGet('')],
  ]
  for (const [name, call] of same) assert.equal(match(call, call).matched, true, name)
})

test('FP: decoded arguments on different objects never bind', () => {
  assert.equal(match(rpcCall({ id: UNRELATED }), rpcCall({ id: VICTIM_NOTE })).matched, false)
  assert.equal(
    match(rpcCall(positional(UNRELATED, 31)), rpcCall(positional(VICTIM_NOTE, 31))).matched,
    false,
  )
})

for (const id of [SCALAR_PIN, POSITIONAL_PIN]) {
  test(`FP pin: ${id} fails closed end to end`, () => {
    const v = verifyPin(readPin(id))
    assert.equal(v.confirmed, false)
  })
}

test('TP twin: the same chain confirms end to end once both calls decode to one argument list', () => {
  const twin = verifyPin(readPin(DECODED_TWIN))
  assert.equal(twin.confirmed, true, twin.reason)
  const pin = readPin(SCALAR_PIN)
  for (const params of [{ id: VICTIM_NOTE }, positional(VICTIM_NOTE, 31)]) {
    const v = verifyPin(pin, { control: rpc(params), probe: rpc(params) })
    assert.equal(v.confirmed, true, v.reason)
  }
  // The decoded near miss: the refused control names an unrelated object, so nothing binds the served probe.
  const miss = verifyPin(pin, {
    control: rpc({ id: UNRELATED }),
    probe: rpc({ id: VICTIM_NOTE }),
  })
  assert.equal(miss.confirmed, false)
})
