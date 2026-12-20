/**
 * @kernel
 * OB-R7-1 P0 fix-forward (<1s, $0): the PRG create id custody (`freshPrgMint` / `requestRawMentionsId`,
 * `object-binding-prg-mention.ts`) reads an undecidable request body as whole ASCII tokens ONLY when the body declares a
 * form media type (multipart or urlencoded: an envelope the slot decoder recognizes but cannot slot). A body under any
 * other media type (or none) can name the id in a spelling no token reading sees (a binary varint `M` = 77), so it
 * stays `unreadable` and the create never counts as a fresh mint of the id its `302 Location` points at.
 *   - FP twins (`victim_object_binding_missing`): a binary or undeclared create body naming the Location id as a
 *     non-ASCII spelling (and, as before, as ASCII digits); a multipart create naming it in a part.
 *   - TPs: a multipart create and a repeated-key urlencoded create whose bodies never name the id still confirm.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'

const ORIGIN = 'http://127.0.0.1:4417'
const HOST = '127.0.0.1:4417'
const CANARY = 'kovo_tc_9a1c5e7b3d2f40a8b6c4e1d9f7a3b5c2'
const OWNER = { persona: 'principal_b', tenant: 'tenant-b', role: 'owner' }
const PEER = { persona: 'principal_a', tenant: 'tenant-a', role: 'owner' }
const UNBOUND = 'victim_object_binding_missing'
const SHOW = '/en/123/notes/77/'

type Actor = typeof OWNER
function ex(
  id: string,
  seq: number,
  actor: Actor | null,
  method: string,
  path: string,
  status: number,
  extra: Partial<TenancyCanaryExchange> = {},
): TenancyCanaryExchange {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    requestHeaders: { host: HOST, ...(actor ? { cookie: `sessionid=${actor.persona}` } : {}) },
    status,
    responseHeaders: {},
    responseBody: '',
    actorPersona: actor?.persona ?? null,
    actorTenant: actor?.tenant ?? null,
    actorRole: actor?.role ?? null,
    credentialFingerprint: actor ? `fp-${actor.persona}` : null,
    ...extra,
  }
}

function verdict(body: string, contentType: string | null): string {
  const create = ex('setup', 10, OWNER, 'POST', '/en/123/notes/add/', 302, {
    requestHeaders: {
      host: HOST,
      cookie: `sessionid=${OWNER.persona}`,
      ...(contentType === null ? {} : { 'content-type': contentType }),
    },
    requestBody: body,
    responseHeaders: { location: SHOW },
  })
  const html = `<html><body><h1>Record</h1><p>${CANARY}</p></body></html>`
  const read = (id: string, seq: number, actor: Actor) =>
    ex(id, seq, actor, 'GET', SHOW, 200, {
      responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
      responseBody: html,
    })
  const probe = read('prb', 14, PEER)
  const anon = ex('anon', 20, null, 'GET', SHOW, 404)
  const input: TenancyCanaryInput = {
    priorRunGrants: [],
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: create,
    probeExchange: probe,
    anonExchanges: [anon],
    controlExchanges: [],
    transcript: [create, read('follow', 11, OWNER), read('readback', 12, OWNER), anon],
  }
  const v = evaluateTenancyCanary(input)
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}

// A protobuf-shaped envelope: field 1 the title, field 2 the varint 77 (one byte, `M`): no ASCII `77` token.
const VARINT = `\n*${CANARY}\u0010M`
const ASCII = `\n*${CANARY}\u0010 77`
const B = 'formBoundaryQx7Lm2'
const part = (name: string, value: string) =>
  `--${B}\r\nContent-Disposition: form-data; name="${name}"\r\n\r\n${value}\r\n`
const upload = `--${B}\r\nContent-Disposition: form-data; name="title"; filename="t.txt"\r\nContent-Type: text/plain\r\n\r\n`

describe('OB-R7-1 P0: only a declared form envelope is read as body tokens by PRG id custody', () => {
  for (const contentType of ['application/x-protobuf', 'application/octet-stream', null]) {
    const label = contentType ?? 'undeclared'
    it(`FP twin: a ${label} create naming the id as a varint never binds`, () => {
      assert.equal(verdict(VARINT, contentType), UNBOUND)
    })
    it(`FP twin: a ${label} create naming the id as ASCII digits never binds`, () => {
      assert.equal(verdict(ASCII, contentType), UNBOUND)
    })
  }
  it('TP: a multipart create (an upload part the slot decoder does not model) without the id confirms', () => {
    const body = `${upload}${CANARY}\r\n${part('lang', 'en')}--${B}--\r\n`
    assert.equal(verdict(body, `multipart/form-data; boundary=${B}`), 'confirmed')
  })
  it('FP twin: the same multipart create naming the id in a part never binds', () => {
    const body = `${upload}${CANARY}\r\n${part('ref', '77')}--${B}--\r\n`
    assert.equal(verdict(body, `multipart/form-data; boundary=${B}`), UNBOUND)
  })
  it('TP: a repeated-key urlencoded create without the id confirms', () => {
    const body = `title=${CANARY}&tag=a&tag=b`
    assert.equal(verdict(body, 'application/x-www-form-urlencoded'), 'confirmed')
  })
})
