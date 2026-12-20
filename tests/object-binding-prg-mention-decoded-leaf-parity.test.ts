/**
 * @kernel
 * OB-R7 P0 59c955bc77 seam pin (<1s, $0): `requestRawMentionsId` (`object-binding-prg-mention.ts`), the veto reading
 * `freshPrgMint` takes on a PRG create, reads one part value the same way in every spelling the host records a form
 * create in. A value carrying a control character right before the redirect id (`prefix` + LF + `77`) is a whole
 * `77` token for the server, so the live JSON part list (`"prefix\n77"`, whose raw escape ends in the letter `n`), the
 * prove transcript and the urlencoded body must all read `unreadable` (veto), never `absent` (fresh mint) and never
 * `mentioned` (a body token is not a decoded slot). The clean twins naming another id read `absent` in every spelling.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { AttestedExchangeRef } from '../src/shared/brands.ts'
import type { PrincipalCustodyKey } from '../src/server/kernel/support/first-sight.ts'
import { hostTenantHandle } from '../src/server/kernel/support/entity-handle.ts'
import { foldRequestHeaders } from '../src/server/kernel/support/object-address-planes.ts'
import {
  clientSentMentionsId,
  requestRawMentionsId,
} from '../src/server/kernel/support/object-binding-prg-mention.ts'
import type { BindingExchange } from '../src/server/kernel/support/object-binding-types.ts'

const ORIGIN = 'http://127.0.0.1:4417'
const MP = 'multipart/form-data; boundary=formBoundaryQx7Lm2'
const URLENC = 'application/x-www-form-urlencoded'

function create(body: string, contentType: string): BindingExchange {
  const headers = { host: '127.0.0.1:4417', 'content-type': contentType }
  return {
    ref: {} as AttestedExchangeRef,
    principal: 'owner' as PrincipalCustodyKey,
    credentialFingerprint: 'fp-owner',
    tenant: hostTenantHandle('tenant-a'),
    roleTier: { kind: 'host_attested', tier: 'owner' },
    origin: ORIGIN,
    generation: 'current',
    responseHeaderValues: ['/en/123/notes/77/'],
    request: {
      method: 'POST',
      target: '/en/123/notes/add/',
      headers: foldRequestHeaders(headers),
      attestedAuthHeaders: [],
      body,
    },
  }
}

/** The one part value in each host spelling of a form create (live JSON part list, prove transcript, urlencoded). */
function spellings(value: string): readonly (readonly [string, BindingExchange])[] {
  const list = JSON.stringify([
    { name: 'title', value: 'note' },
    { name: 'ref', value },
  ])
  const transcript = `--part name="title"\r\nnote\r\n--part name="ref"\r\n${value}`
  const form = `title=note&ref=${encodeURIComponent(value)}&tag=a&tag=b`
  return [
    ['live JSON part list', create(list, MP)],
    ['prove transcript', create(transcript, MP)],
    ['urlencoded (repeated key)', create(form, URLENC)],
  ]
}

describe('OB-R7 P0 59c955bc77: one part value reads alike in every recorded form-create spelling', () => {
  for (const ctrl of ['\n', '\r', '\t', '\b', '\f', '\u0007', '\u000b']) {
    const label = JSON.stringify(ctrl)
    it(`a value spelling ${label} before the redirect id vetoes in every spelling`, () => {
      for (const [spelling, x] of spellings(`prefix${ctrl}77`)) {
        assert.equal(requestRawMentionsId(x, '77'), 'unreadable', `${spelling} ${label}`)
        assert.equal(clientSentMentionsId(x, '77'), 'unreadable', `${spelling} ${label}`)
      }
    })
    it(`clean twin: a value spelling ${label} before another id reads absent in every spelling`, () => {
      for (const [spelling, x] of spellings(`prefix${ctrl}78`))
        assert.equal(requestRawMentionsId(x, '77'), 'absent', `${spelling} ${label}`)
    })
  }
  it('the live JSON part list records the control char as an escape ending in a letter (the pre-fix blind spot)', () => {
    const body = spellings('prefix\n77')[0]![1].request.body
    assert.equal(typeof body, 'string')
    assert.ok((body as string).includes('prefix\\n77'), String(body))
  })
})
