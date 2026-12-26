/**
 * A numeric own-principal id past 2^53 is matched by its verbatim wire numeral: `JSON.parse` rounds
 * `9007199254740993` to `9007199254740992`, which left the persona's own account unshielded and refused a neighbour's.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  PersonaSelfPrincipalLedger,
  readRecord,
} from '../src/server/boundary/transport/persona-self-principal.ts'

const JSON_TYPE = 'application/json'
const OWN = '9007199254740993'
const ROUNDED = '9007199254740992'
const host = { event: () => assert.fail('no truncation') }

function attest(bodies: Readonly<Record<string, string>>): PersonaSelfPrincipalLedger {
  const ledger = new PersonaSelfPrincipalLedger()
  for (const [handle, body] of Object.entries(bodies))
    ledger.observe(
      {
        ...{ runKey: 'r', handle, origin: 'https://app.example' },
        ...{ pathAndQuery: '/api/users/me', method: 'GET', status: 200 },
      },
      { body, mediaType: JSON_TYPE },
      host,
    )
  return ledger
}

test('a 64-bit own id is shielded under its exact spelling; the rounded neighbour is admitted', () => {
  const ledger = attest({
    owner: `{"id":${OWN},"name":"owner"}`,
    member: '{"id":9007199254740999,"name":"member"}',
  })
  const deny = (path: string) => ledger.ownPrincipalMutationDenial('r', 'owner', 'PATCH', path)
  assert.match(deny(`/api/users/${OWN}`) ?? '', new RegExp(`principal id ${OWN}`))
  assert.equal(deny(`/api/users/${ROUNDED}`), null)
  assert.deepEqual(
    ledger.sharedPrincipalAddressedBy('r', `/api/users/${OWN}/password`, 'any_persona'),
    { kind: 'addressed', handle: 'owner' },
  )
})

test('two personas whose ids round to one double stay two principals', () => {
  const ledger = attest({ owner: `{"id":${OWN}}`, member: `{"id":${ROUNDED}}` })
  for (const [handle, own, peer] of [
    ['owner', OWN, ROUNDED],
    ['member', ROUNDED, OWN],
  ] as const) {
    const deny = (id: string) =>
      ledger.ownPrincipalMutationDenial('r', handle, 'DELETE', `/api/users/${id}`)
    assert.notEqual(deny(own), null, handle)
    assert.equal(deny(peer), null, handle)
  }
})

test('scalars keep their wire type and numeral; a body with no single id attests nothing', () => {
  const record = readRecord(
    `{"id":"u1","n":1,"s":"1","big":${OWN},"ok":true,"none":null,"o":{}}`,
    JSON_TYPE,
  )
  assert.equal(record?.id, 'u1')
  assert.deepEqual(
    [...(record?.scalars ?? [])],
    [
      ['id', '"u1"'],
      ['n', '1'],
      ['s', '"1"'],
      ['big', OWN],
      ['ok', 'true'],
      ['none', 'null'],
    ],
  )
  for (const body of ['{"id":1,"id":2}', '{"id":1', '{"id":""}', '{"id":true}', '{"id":null}'])
    assert.equal(readRecord(body, JSON_TYPE), null, body)
})
