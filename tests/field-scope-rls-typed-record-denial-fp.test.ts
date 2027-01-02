// @kernel @fixes c60-58e003c12c
/**
 * c60-58e003c12c: when null propagation blanks the record root, only the typed error's `path` tells a denied record from a
 * denied field. A same-tenant 2xx denial at `['record']` or without a path, and the same body on a wire 403, deny the
 * record and never confirm `field_scope_rls`; a 2xx denial at `['record', 'title']` names the claimed field and confirms.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/index.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/index.ts'
import { evaluateFieldScopeRls } from '../src/server/kernel/oracles/field-scope-rls.ts'
import { withAnonControl } from './helpers/field-scope-anon-control.ts'

const C = 'kovo_tc_8b1f4e07d2c95a36e0d7b4f19c62a85d'
const OBJ = 'rec-58e003'
const TENANT = 'tenant-a'
const READ = `query { record(id: "${OBJ}") { id title } }`

const gql = (
  id: string,
  seq: number,
  persona: string,
  query: string,
  status: number,
  body: unknown,
): RawFactExchangeInput => ({
  exchangeId: id,
  seq,
  origin: 'http://127.0.0.1:4411',
  method: 'POST',
  pathAndQuery: '/graphql',
  actorPersona: persona,
  tenant: TENANT,
  role: 'member',
  status,
  requestHeaders: { authorization: `Bearer tok-${persona}` },
  requestBody: JSON.stringify({ query }),
  requestJson: { query },
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify(body),
  responseJson: body,
})

/** `bo` reads the record twice around a feed that lists its title; both reads answer the typed denial at `path`. */
const judge = (status: number, path?: readonly string[]) => {
  const error = {
    message: 'Forbidden',
    extensions: { code: 'FORBIDDEN' },
    ...(path === undefined ? {} : { path }),
  }
  const denial = { data: { record: null }, errors: [error] }
  const mint = `mutation { setTitle(id: "${OBJ}", title: "${C}") { id } }`
  const exchanges = [
    gql('mint', 1, 'ada', mint, 200, { data: { setTitle: { id: OBJ } } }),
    gql('priv', 2, 'ada', READ, 200, { data: { record: { id: OBJ, title: C } } }),
    gql('mask_before', 3, 'bo', READ, status, denial),
    gql('witness', 4, 'bo', 'query { feed { items { id title } } }', 200, {
      data: { feed: { items: [{ id: OBJ, title: C }] } },
    }),
    gql('mask_after', 5, 'bo', READ, status, denial),
  ]
  return evaluateFieldScopeRls({
    graph: buildEvidenceFactGraph({
      exchanges: withAnonControl(exchanges, 'witness'),
      mintedCanaries: [
        {
          value: C,
          tenant: TENANT,
          persona: 'ada',
          mintExchangeId: 'mint',
          mintSeq: 1,
          objectId: OBJ,
        },
      ],
    }),
    claim: {
      canary: C,
      objectId: OBJ,
      fieldPath: 'title',
      privilegedExchangeId: 'priv',
      witnessExchangeId: 'witness',
    },
  })
}
const assertRecordDenied = (v: ReturnType<typeof judge>, label: string): void => {
  assert.equal(v.confirmed, false, label)
  assert.equal(v.rejectedBy, 'mask_record_denied_ambiguous', `${label}: ${v.reason}`)
}

test('clean twin: a same-tenant 2xx typed denial at the record root never confirms', () => {
  assertRecordDenied(judge(200, ['record']), 'path [record]')
})

test('clean twin: a same-tenant 2xx typed denial without a path never confirms', () => {
  assertRecordDenied(judge(200), 'no path')
})

test('clean twin: the same typed denial on a wire 403 denies the record whatever its path names', () => {
  assertRecordDenied(judge(403), '403, no path')
  assertRecordDenied(judge(403, ['record']), '403, path [record]')
  assertRecordDenied(judge(403, ['record', 'title']), '403, path [record, title]')
})

test('TP twin: a same-tenant 2xx typed denial at the claimed field confirms', () => {
  const v = judge(200, ['record', 'title'])
  assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
  assert.deepEqual(v.evidence.maskExchangeIds, ['mask_before', 'mask_after'])
})
