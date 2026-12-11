/**
 * Verify Fix predicate compilation fails closed on requests the retest cannot reproduce faithfully.
 *
 * A compiled step replays only `requestJson` plus allowlisted headers (credentials are re-injected per persona).
 * Dropping a non-JSON request body or a non-credential app header would replay a different request whose refusal
 * reads as `fixed`, so such steps must never compile. Clean twins (JSON bodies, credential + transport headers)
 * still compile.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  signHostRecord,
  type CompositeProofReceipt,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import { compileVerifyFixPredicate } from '../src/server/verify-fix-predicate.ts'

const KEY = 'verify-fix-compile-key-0123456789abcdef'
const ORIGIN = 'https://app.example.test'
const PATH = '/api/docs/42'

interface ReqShape {
  method?: string
  requestHeaders?: Record<string, string>
  requestJson?: unknown
  requestBody?: string
}

function entry(
  id: string,
  arm: 'control' | 'probe',
  status: number,
  ts: number,
  req: ReqShape,
): HostTranscriptEntry {
  const base: HostTranscriptEntry = {
    exchangeId: id,
    origin: ORIGIN,
    timestampMs: ts,
    actorPersona: 'alice',
    step: {
      id,
      arm,
      method: req.method ?? 'GET',
      route: PATH,
      pathAndQuery: PATH,
      status,
      actor: { handle: 'alice', role: 'member', tenant: null, auth: 'cookie', sameSite: null },
      json: status === 403 ? { error: 'forbidden' } : { id: 42, title: 'Quarterly plan' },
      requestHeaders: req.requestHeaders ?? { accept: 'application/json' },
      ...(req.requestJson !== undefined ? { requestJson: req.requestJson } : {}),
      ...(req.requestBody !== undefined ? { requestBody: req.requestBody } : {}),
    },
  }
  return { ...base, hostSignature: signHostRecord(base, KEY) }
}

const receipt = {
  chainId: 'verify-fix-compile',
  terminalVulnClass: 'idor',
  hops: [{ hopId: 'hop_1', exchangeIds: ['ex-probe'] }],
  causalEdges: [],
  terminalImpact: {
    terminalHopId: 'hop_1',
    preChainControlExchangeIds: ['ex-ctrl'],
    postChainReadbackExchangeIds: [],
  },
  replayMode: 'fresh_clean_replay',
} as unknown as CompositeProofReceipt

function compile(probe: ReqShape, control: ReqShape = {}) {
  const entries = [
    entry('ex-ctrl', 'control', 403, 1_000, control),
    entry('ex-probe', 'probe', 200, 2_000, probe),
  ]
  return compileVerifyFixPredicate(receipt, { entries }, { confirmed: true, signingKey: KEY })
}

test('clean twin: a JSON GET with credential and transport headers compiles without replaying credentials', () => {
  const p = compile({
    requestHeaders: {
      accept: 'application/json',
      authorization: 'Bearer persona-injected-value',
      cookie: 'sid=persona',
      'x-api-key': 'k-123',
      'user-agent': 'kovo-test',
      'sec-fetch-mode': 'cors',
      host: 'app.example.test',
    },
  })
  assert.ok(p, 'a faithfully replayable access receipt compiles')
  const probe = p.steps.find(s => s.id === 'ex-probe')!
  assert.deepEqual(probe.headers, { accept: 'application/json' })
})

test('clean twin: a POST with a JSON body compiles and carries the body', () => {
  const body = { title: 'renamed' }
  const p = compile({
    method: 'POST',
    requestHeaders: { 'content-type': 'application/json' },
    requestJson: body,
  })
  assert.ok(p)
  assert.deepEqual(p.steps.find(s => s.id === 'ex-probe')!.requestJson, body)
})

test('fail closed: a recorded non-JSON request body never compiles', () => {
  const p = compile({
    method: 'POST',
    requestBody: 'title=renamed&owner=b',
    requestHeaders: { accept: 'application/json' },
  })
  assert.equal(p, null, 'replaying without the form body would earn a 4xx that reads as fixed')
})

test('fail closed: a body-carrying method that declared a content-type but has no JSON body never compiles', () => {
  const p = compile({
    method: 'PUT',
    requestHeaders: {
      'content-type': 'application/x-www-form-urlencoded',
      accept: 'application/json',
    },
  })
  assert.equal(p, null)
})

test('fail closed: a dropped non-credential app header on any cited step never compiles', () => {
  assert.equal(
    compile({ requestHeaders: { accept: 'application/json', 'x-scope-ref': 'acct-b' } }),
    null,
  )
  assert.equal(
    compile({}, { requestHeaders: { accept: 'application/json', 'x-scope-ref': 'acct-a' } }),
    null,
    'the control arm is held to the same replay-fidelity bar',
  )
})
