/**
 * Rung-1 guard (<5s): an HTML / PRG create redirecting to an id-less listing (`/lists/`) binds the victim object only
 * through two owner GETs of the object's own show page (`/<collection>/<id>`). (1) The `adoptRecordedValue` refusal over the
 * id-less Location names that show-page step after adopting from the listing page. (2) The
 * `victim_object_binding_missing` facts mirror the kernel's path-id rule: a canary-returning owner GET of the listing
 * page is not reported as a satisfied readback, while two owner GETs of the show page are.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  adoptRecordedValue,
  newProveRoundBindings,
} from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import { victimObjectBindingNote } from '../src/server/verify/coding-prove/prove-object-binding-facts.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'

const CANARY = 'kovo_tc_DDDDDDDDDDDDDDDDDDDDDDDDDDDD'
const HTML = { 'content-type': 'text/html; charset=utf-8' }

function exchange(over: Partial<RecordedProveExchange> & { seq: number }): RecordedProveExchange {
  const path = over.path ?? '/'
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
    responseHeaders: HTML,
    responseBody: '',
    responseJson: undefined,
    actorPersona: 'org_a',
    actorTenant: 'tenant-a',
    actorRole: 'admin',
    credentialFingerprint: 'fp-a',
    usedHandles: [],
    ...over,
  }
}

const setup = exchange({
  seq: 1,
  method: 'POST',
  path: '/lists',
  status: 302,
  roleTag: 'victimSetup',
  requestBody: `name=${CANARY}`,
  responseHeaders: { location: '/lists/' },
  headerCustody: { locationCount: 1, headerTruncated: false },
})
const listing = (seq: number) =>
  exchange({ seq, path: '/lists', responseBody: `<a href="/lists/42">${CANARY}</a>` })
const show = (seq: number) =>
  exchange({ seq, path: '/lists/42', responseBody: `<h1>${CANARY}</h1>` })
const probe = (seq: number) =>
  exchange({
    seq,
    path: '/lists/42',
    roleTag: 'probe',
    actorPersona: 'org_b',
    actorTenant: 'tenant-b',
    credentialFingerprint: 'fp-b',
    responseBody: '<h1>x</h1>',
  })

function refusal(ex: RecordedProveExchange): string {
  try {
    adoptRecordedValue(
      newProveRoundBindings(),
      [ex],
      ex.exchangeId,
      '/location/path/0',
      undefined,
      {
        maskMinted: t => t,
        resolveHandles: t => t,
        onCounter: () => {},
      },
    )
  } catch (err) {
    return (err as Error).message
  }
  throw new Error('expected a refusal')
}

describe('id-less listing redirect: adoptRecordedValue guidance names the show-page owner GETs', () => {
  it('after adopting from the listing page, instructs two owner GETs of /<collection>/<id>', () => {
    const msg = refusal(setup)
    assert.ok(/Location names no id-shaped segment/.test(msg))
    assert.ok(/owner's 2xx listing page/.test(msg))
    assert.ok(/two owner GETs of the object's own show page \/<collection>\/<id>/.test(msg))
    assert.ok(
      /location=id-less \(names no id segment: read the id from the owner's 2xx listing page/.test(
        msg,
      ),
    )
    assert.ok(/a listing page never binds/.test(msg))
  })
})

describe('victim_object_binding_missing facts mirror the kernel path-id readback rule', () => {
  it('owner GETs of the listing page (no id in path) are not a satisfied readback', () => {
    const p = probe(4)
    const note = victimObjectBindingNote([setup, listing(2), listing(3), p], setup, p, CANARY, 0)
    assert.ok(/ownerHtmlReadback=#3 /.test(note))
    assert.ok(/ownerReadbackCounted=false readbackPathNamesNoId=true/.test(note))
    assert.ok(/send two owner GETs of \/<collection>\/<id>/.test(note))
    assert.ok(!note.includes(CANARY))
  })

  it('two owner GETs of the show page are reported counted, preferred over a later listing read', () => {
    const p = probe(5)
    const note = victimObjectBindingNote(
      [setup, show(2), show(3), listing(4), p],
      setup,
      p,
      CANARY,
      0,
    )
    assert.ok(/ownerHtmlReadback=#3 /.test(note))
    assert.ok(/path=\/lists\/:id/.test(note))
    assert.ok(!/ownerReadbackCounted=false/.test(note))
  })

  it('a single show-page GET after the listing is the skipped slot, not a listing gap', () => {
    const p = probe(3)
    const note = victimObjectBindingNote([setup, show(2), p], setup, p, CANARY, 0)
    assert.ok(/skippedFirstPostCreateRead=true/.test(note))
    assert.ok(!/readbackPathNamesNoId/.test(note))
  })
})
