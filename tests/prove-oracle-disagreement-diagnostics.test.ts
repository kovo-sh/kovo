/**
 * Rung-1 guard (<5s, $0, no network): a single-hop terminal `oracle_disagreement` reject keeps the untouched kernel
 * verdict and renders the round's own recorded probe / control arms as secret-free `terminal arm:` detail lines
 * (control status / route parity / credential presence, probe status / media type / JSON shape / request delta).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { ProveGuardAnchorPort } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { proveRejectionDetailOf } from '../src/server/verify/coding-prove/prove-rejection-detail.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'

const CODE = 'oracle_disagreement'
const noGuards: ProveGuardAnchorPort = { kind: 'unavailable', reason: 'no_repo' }
const JSON_HEADERS = { 'Content-Type': 'application/json; charset=utf-8' }

function exchange(over: Partial<RecordedProveExchange> & { seq: number }): RecordedProveExchange {
  const path = over.path ?? '/api/reports/7'
  const json = over.responseJson
  return {
    exchangeId: `x${over.seq}`,
    origin: 'http://127.0.0.1:1',
    method: 'GET',
    path,
    pathAndQuery: path,
    query: {},
    rawRequestUrl: path,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: json === undefined ? {} : JSON_HEADERS,
    responseBody: json === undefined ? '' : JSON.stringify(json),
    responseJson: json,
    actorPersona: 'alice',
    actorTenant: 'tenant-a',
    actorRole: null,
    credentialFingerprint: 'fp-alice',
    usedHandles: [],
    ...over,
  }
}

const anonDenied = (seq = 1) =>
  exchange({
    seq,
    roleTag: 'control',
    status: 401,
    actorPersona: 'anonymous',
    actorTenant: null,
    credentialFingerprint: null,
  })

describe('oracle_disagreement terminal arm detail lines', () => {
  const detail = (exchanges: readonly RecordedProveExchange[], failedStage = 'terminal_oracle') =>
    proveRejectionDetailOf({
      result: { reasonCode: CODE, failedStage, hint: CODE },
      exchanges,
      guardAnchors: noGuards,
      evidence: { kind: 'unbound', reason: 'no run fact log' },
    })

  it('renders control parity / credential presence and probe media type / empty shape / delta', () => {
    const lines = detail([
      anonDenied(),
      exchange({ seq: 2, roleTag: 'probe', responseJson: { data: [], total: 0 } }),
    ])
    assert.deepEqual(lines, [
      'terminal arm control anonymous: #1 GET /api/reports/7 -> 401 (probe method+path: same; no credential)',
      'terminal arm probe alice: #2 GET /api/reports/7 -> 200 application/json keys{data[0],total}; ' +
        'differs from control #1 in [credential]',
    ])
  })

  it('names a missing control and an identical request', () => {
    const solo = detail([exchange({ seq: 1, roleTag: 'probe', status: 302 })])
    assert.equal(solo[0], 'terminal arm control: none recorded in the control slot')
    assert.ok(solo[1]!.endsWith('none non-json; no control to compare'), solo[1])
    const twin = detail([
      exchange({ seq: 1, roleTag: 'control', status: 403 }),
      exchange({ seq: 2, roleTag: 'probe' }),
    ])
    assert.ok(twin[1]!.endsWith('differs from control #1 in [nothing]'), twin[1])
  })

  it('stays silent on another terminal reject code', () => {
    const lines = proveRejectionDetailOf({
      result: { reasonCode: 'publicness', failedStage: 'terminal_oracle', hint: 'x' },
      exchanges: [anonDenied(), exchange({ seq: 2, roleTag: 'probe' })],
      guardAnchors: noGuards,
      evidence: { kind: 'unbound', reason: 'no run fact log' },
    })
    assert.deepEqual(lines, [])
  })
})
