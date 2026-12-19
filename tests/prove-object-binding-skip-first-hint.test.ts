/**
 * Rung-1 guard (<5s): the `victim_object_binding_missing` owner-readback fact follows the kernel's created-object
 * lineage rule (`tenancy-created-id.ts` `lineageAfter` + the skipped first post-create slot). A single post-create owner
 * read (e.g. an auto-followed PRG redirect) is reported as NOT counted. Two post-create owner reads report `ownerHtmlReadback` counted, and a read past an owner credential change
 * with no prior `Set-Cookie` is reported off the lineage.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { victimObjectBindingNote } from '../src/server/verify/coding-prove/prove-object-binding-facts.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'

const CANARY = 'kovo_tc_CCCCCCCCCCCCCCCCCCCCCCCCCCCC'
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
  path: '/notes',
  status: 302,
  roleTag: 'victimSetup',
  requestBody: `title=${CANARY}`,
  responseHeaders: { location: '/notes/q7a9k2' },
  headerCustody: { locationCount: 1, headerTruncated: false },
})
const ownerRead = (seq: number, over: Partial<RecordedProveExchange> = {}) =>
  exchange({ seq, path: '/notes/q7a9k2', responseBody: `<h1>${CANARY}</h1>`, ...over })
const probeAt = (seq: number) =>
  exchange({
    seq,
    path: '/notes/q7a9k2',
    roleTag: 'probe',
    actorPersona: 'org_b',
    actorTenant: 'tenant-b',
    credentialFingerprint: 'fp-b',
    responseBody: '<h1>x</h1>',
  })

describe('victim_object_binding_missing: owner readback follows the kernel skip-first lineage rule', () => {
  it('one post-create owner read (auto-followed PRG) is the skipped slot: names it and prescribes a second GET', () => {
    const follow = ownerRead(2)
    const probe = probeAt(3)
    const note = victimObjectBindingNote([setup, follow, probe], setup, probe, CANARY, 0)
    assert.match(note, /ownerHtmlReadback=#2 \[-\] HTTP 200 /)
    assert.match(note, /ownerReadbackCounted=false skippedFirstPostCreateRead=true/)
    assert.match(note, /kernel skips the FIRST owner response after the create/)
    assert.match(note, /auto-followed PRG 302 \/ 303 redirect/)
    assert.match(note, /send a second independent owner GET of \/notes\/\S+/)
    assert.doesNotMatch(note, new RegExp(CANARY))
  })

  it('two post-create owner reads: the second is counted (no uncounted marker)', () => {
    const probe = probeAt(4)
    const exchanges = [setup, ownerRead(2), ownerRead(3), probe]
    const note = victimObjectBindingNote(exchanges, setup, probe, CANARY, 0)
    assert.match(
      note,
      /ownerHtmlReadback=#3 \[-\] HTTP 200 \(content-type text\/html; charset=utf-8\) path=\/notes\/\S+ adoptShadowedByMint=false$/,
    )
    assert.doesNotMatch(note, /ownerReadbackCounted=false|skippedFirstPostCreateRead/)
  })

  it('a canary-free first slot (e.g. a list page) still lets the second owner read count', () => {
    const probe = probeAt(4)
    const list = exchange({ seq: 2, path: '/notes', responseBody: '<ul></ul>' })
    const note = victimObjectBindingNote(
      [setup, list, ownerRead(3), probe],
      setup,
      probe,
      CANARY,
      0,
    )
    assert.match(note, /ownerHtmlReadback=#3 /)
    assert.doesNotMatch(note, /ownerReadbackCounted=false/)
  })

  it('a read after a credential change with no prior Set-Cookie is off the lineage', () => {
    const probe = probeAt(4)
    const relogin = ownerRead(3, { credentialFingerprint: 'fp-a2' })
    const note = victimObjectBindingNote(
      [setup, ownerRead(2), relogin, probe],
      setup,
      probe,
      CANARY,
      0,
    )
    assert.match(note, /ownerHtmlReadback=#3 /)
    assert.match(
      note,
      /ownerReadbackCounted=false owner credential lineage broken at #3 \[-\] HTTP 200 \(credential fingerprint changed without a prior Set-Cookie\)/,
    )
  })

  it('a credential change right after a Set-Cookie stays on the lineage', () => {
    const probe = probeAt(4)
    const cookied = ownerRead(2, { responseHeaders: { ...HTML, 'set-cookie': 's=2' } })
    const rotated = ownerRead(3, { credentialFingerprint: 'fp-a2' })
    const note = victimObjectBindingNote([setup, cookied, rotated, probe], setup, probe, CANARY, 0)
    assert.match(note, /ownerHtmlReadback=#3 /)
    assert.doesNotMatch(note, /ownerReadbackCounted=false/)
  })
})
