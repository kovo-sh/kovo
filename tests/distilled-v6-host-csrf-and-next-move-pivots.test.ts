/**
 * Rung-1 guard (<5s, $0, no network): host-only choreography fixes that keep the untouched kernel verdicts but cite
 * the right step:
 *   - `csrf_bypass` cites the role:'control' sending the probe's own method + path, not a setup step tagged first,
 *     and names the gap when no control matches.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { selectCsrfControl } from '../src/server/verify/coding-prove/prove-csrf-control-selection.ts'
import { resolveOracleRoute } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'

function exchange(over: Partial<RecordedProveExchange> & { seq: number }): RecordedProveExchange {
  const path = over.path ?? '/'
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
    responseHeaders: {},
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

const csrfMode = () => {
  const mode = resolveOracleRoute('protocol_state')?.spec.modes.find(m => m.mode === 'csrf_bypass')
  assert.ok(mode, 'csrf_bypass registry contract')
  return mode
}

describe('csrf_bypass control selection matches the probe operation', () => {
  const tokenFetch = exchange({ seq: 1, path: '/api/v1/session/csrf', roleTag: 'control' })
  const login = exchange({ seq: 2, method: 'POST', path: '/auth/login', roleTag: 'control' })
  const realControl = exchange({ seq: 3, method: 'POST', path: '/api/notes', roleTag: 'control' })
  const probe = exchange({ seq: 5, method: 'post', path: '/api/notes', roleTag: 'probe' })

  it('cites the same-operation control, never the setup step tagged first', () => {
    const picked = selectCsrfControl([tokenFetch, login, realControl, probe], csrfMode(), probe)
    assert.equal(picked.control, realControl)
    assert.equal(picked.mismatch, undefined)
  })

  it('prefers an exact path-and-query match over a path-only match', () => {
    const q = { ...realControl, seq: 4, exchangeId: 'x4', pathAndQuery: '/api/notes?draft=1' }
    const qProbe = { ...probe, pathAndQuery: '/api/notes?draft=1' }
    const picked = selectCsrfControl([realControl, q, qProbe], csrfMode(), qProbe)
    assert.equal(picked.control, q)
  })

  it('names the gap when no control sends the probe operation (first control still cited)', () => {
    const picked = selectCsrfControl([tokenFetch, login, probe], csrfMode(), probe)
    assert.equal(picked.control, tokenFetch)
    assert.ok(picked.mismatch?.includes('POST /api/notes'), String(picked.mismatch))
    assert.ok(picked.mismatch?.includes('GET /api/v1/session/csrf'), String(picked.mismatch))
  })

  it('a lone control is cited unchanged', () => {
    assert.equal(selectCsrfControl([login, probe], csrfMode(), probe).control, login)
  })
})
