/**
 * Rung-1 guard (<5s, $0, no network): host-only choreography fixes that keep the untouched kernel verdicts but cite
 * the right step:
 *   - `csrf_bypass` cites the role:'control' sending the probe's own method + path, not a setup step tagged first,
 *     and names the gap when no control matches;
 *   - a PRG `Location` ending in a static view segment names the exact Location read the binding needs.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { selectCsrfControl } from '../src/server/verify/coding-prove/prove-csrf-control-selection.ts'
import { victimObjectBindingNote } from '../src/server/verify/coding-prove/prove-object-binding-facts.ts'
import { resolveOracleRoute } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'

const CANARY = 'kovo_tc_BBBBBBBBBBBBBBBBBBBBBBBBBBBB'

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

describe('PRG Location with a static tail names the exact Location read', () => {
  const setup = exchange({
    seq: 1,
    method: 'POST',
    path: '/items',
    status: 303,
    roleTag: 'victimSetup',
    requestBody: `title=${CANARY}`,
    responseHeaders: { location: '/items/4821/edit' },
    headerCustody: { locationCount: 1, headerTruncated: false },
  })
  const probe = exchange({ seq: 3, path: '/items/4821', roleTag: 'probe', actorPersona: 'eve' })

  it('names the Location path when the beforeRead read another path', () => {
    const before = exchange({ seq: 2, path: '/items', roleTag: 'beforeRead' })
    const note = victimObjectBindingNote([setup, before, probe], setup, probe, CANARY, 0)
    assert.ok(note.includes('prgStaticTail="edit" beforeRead=/items;'), note)
    assert.ok(note.includes("role:'beforeRead' 2xx read of exactly /items/4821/edit"), note)
  })

  it('stays silent when the beforeRead already read the Location', () => {
    const before = exchange({ seq: 2, path: '/items/4821/edit', roleTag: 'beforeRead' })
    const note = victimObjectBindingNote([setup, before, probe], setup, probe, CANARY, 0)
    assert.ok(!note.includes('prgStaticTail='), note)
  })

  it('an id-tailed Location carries no static-tail fact', () => {
    const idTail = { ...setup, responseHeaders: { location: '/items/4821' } }
    const note = victimObjectBindingNote([idTail, probe], idTail, probe, CANARY, 0)
    assert.ok(note.includes('anchorLocation='), note)
    assert.ok(!note.includes('prgStaticTail='), note)
  })
})
