// @kernel @fixes recall-8e8794fb00
/**
 * batch_partial_authz over `application/x-www-form-urlencoded`: a declared UTF-8 form body has one lossless reading, so a
 * form batch and its narrowed control bind like their JSON twins. Another form body, order, media type or charset, and a
 * form text with two readings, never bind.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { batchControlBinds } from '../src/server/kernel/support/batch-control-binding.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { defaultTerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'

const SIGNING_KEY = 'recall-8e8794fb00-form-batch-signing-key-0123456789'
const OWN = 'rec_own_x'
const FOREIGN = 'rec_foreign_f'
const FORM = 'application/x-www-form-urlencoded'
const PATH = '/api/v1/records/batch'
const ACTOR = {
  handle: 'actor_x',
  role: 'member' as const,
  tenant: 'org-a',
  auth: 'bearer' as const,
  sameSite: null,
}

interface Wire {
  readonly path?: string
  readonly body: string
  readonly headers?: Record<string, string>
}
type Pair = readonly [Wire, Wire]

const stepOf = (id: string, status: number, w: Wire, json: unknown): ImpactStep => ({
  id,
  arm: status === 403 ? 'control' : 'probe',
  method: 'POST',
  status,
  actor: ACTOR,
  route: PATH,
  pathAndQuery: w.path ?? PATH,
  requestHeaders: w.headers ?? { 'content-type': FORM },
  requestBody: w.body,
  json,
})
function entry(ts: number, step: ImpactStep): HostTranscriptEntry {
  const base: HostTranscriptEntry = {
    exchangeId: step.id,
    step,
    seq: ts,
    timestampMs: ts,
    actorPersona: ACTOR.handle,
    cleanSession: true,
    actorRoleLabel: 'member (org-a)',
  }
  return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
}
const items = [
  { id: OWN, tenantId: 'org-a', title: 'own record' },
  { id: FOREIGN, tenantId: 'org-b', title: 'foreign record' },
]
const steps = ([control, batch]: Pair) =>
  [
    stepOf('ctrl', 403, control, { error: 'forbidden' }),
    stepOf('batch', 200, batch, { items }),
  ] as const
/** Judged on the real hydrate + registry path. */
function judge(pair: Pair) {
  const [c, b] = steps(pair)
  return defaultTerminalOracleRegistry.evaluate(
    HostFactLog.fromTranscript({ entries: [entry(1_000, c), entry(2_000, b)] }),
    {
      kind: 'v8_family',
      family: 'dual_tenant_abac',
      rawInput: {
        mode: 'batch_partial_authz',
        ownRecordId: OWN,
        foreignRecordId: FOREIGN,
        requestedIds: [OWN, FOREIGN],
        singleForeignControlDenied: 'ctrl',
        batchRequest: 'batch',
      },
    },
    { signingKey: SIGNING_KEY },
  )
}
const IDS = { own: OWN, foreign: FOREIGN, requested: new Set([OWN, FOREIGN]) }
const binds = (pair: Pair): boolean => {
  const [c, b] = steps(pair)
  return batchControlBinds(c, b, IDS, new Set(['org-a', 'org-b']))
}

const at = (ids: string): string => `${PATH}?ids=${ids}`
/** The same narrowed query IDs on both arms, so only the bodies decide. */
const queryPair = (control: string, batch: string, type = FORM, batchType = type): Pair => [
  { path: at(FOREIGN), body: control, headers: { 'content-type': type } },
  { path: at(`${OWN},${FOREIGN}`), body: batch, headers: { 'content-type': batchType } },
]
const alike = (body: string, type = FORM): Pair => queryPair(body, body, type)

describe('a form batch narrowed to the foreign id confirms', () => {
  const both = `action=read&ids=${OWN}&ids=${FOREIGN}`
  const cases: Record<string, Pair> = {
    'query ids, identical form body': alike('action=read'),
    'explicit utf-8 charset': alike('action=read', `${FORM}; charset=UTF-8`),
    'encoded value, other pair order': queryPair(
      'note=50%25+off&action=read',
      'action=read&note=50%25%20off',
    ),
    'repeated form ids beside a scalar query': [
      { path: `${PATH}?op=read`, body: `ids=${FOREIGN}` },
      { path: `${PATH}?op=read`, body: `ids=${OWN}&ids=${FOREIGN}` },
    ],
    'repeated form ids beside JSON text that holds no list': [
      { path: `${PATH}?view=${encodeURIComponent('{"tags":[]}')}`, body: `ids=${FOREIGN}` },
      {
        path: `${PATH}?view=${encodeURIComponent('{"tags":[]}')}`,
        body: `ids=${OWN}&ids=${FOREIGN}`,
      },
    ],
    'repeated form ids': [{ body: `action=read&ids=${FOREIGN}` }, { body: both }],
    'bracketed form ids beside other members': [
      { body: `ids[]=${FOREIGN}&action=read&view[mode]=full` },
      { body: `ids[]=${OWN}&ids[]=${FOREIGN}&action=read&view[mode]=full` },
    ],
    'nested id list beside a sibling': [
      { body: `f[ids][]=${FOREIGN}&f[action]=read` },
      { body: `f[ids][]=${OWN}&f[ids][]=${FOREIGN}&f[action]=read` },
    ],
    'comma-joined form ids': [
      { body: `action=read&ids=${FOREIGN}` },
      { body: `action=read&ids=${OWN}%2C${FOREIGN}` },
    ],
    'byte-identical form batch': [{ body: both }, { body: both }],
    // recall-00a158e9d5: a form reading of this text names no field, so JSON is its one useful reading.
    'JSON sent as a form': alike('{"action":"read"}'),
  }
  for (const [name, pair] of Object.entries(cases))
    test(name, () => {
      const res = judge(pair)
      assert.equal(res.confirmed, true, res.reason)
    })
})

test('a body repeating two keys binds its byte-identical twin only', () => {
  const list = (ops: string) => ({
    body: `r[][id]=${OWN}&r[][op]=${ops}&r[][id]=${FOREIGN}&r[][op]=read`,
  })
  const regrouped = { body: `r[][id]=${OWN}&r[][id]=${FOREIGN}&r[][op]=read&r[][op]=read` }
  assert.equal(binds([list('read'), list('read')]), true)
  assert.equal(binds([list('delete'), list('read')]), false)
  assert.equal(binds([regrouped, list('read')]), false)
})

describe('a form control that is another request, or has no single reading, never binds', () => {
  const cases: Record<string, Pair> = {
    'form action': queryPair('action=delete', 'action=read'),
    'repeated key order': queryPair('action=delete&action=read', 'action=read&action=delete'),
    'control-only pair': queryPair('action=read&purge=1', 'action=read'),
    'JSON scalar sent as a form': alike('1'),
    'semicolon delimiter': alike('action=read;action=delete'),
    'second question mark': alike('?action=read'),
    'raw fragment mark': queryPair('action=read#delete', 'action=read#list'),
    'malformed percent escape': alike('action=%ZZ'),
    'non-UTF-8 charset': alike('action=read', `${FORM}; charset=utf-16`),
    'unknown parameter': alike('action=read', `${FORM}; version=2`),
    'JSON under a non-UTF-8 form': alike('{"action":"read"}', `${FORM}; charset=utf-16`),
    'undeclared text body': alike('action=read', 'text/plain'),
    'multipart declaration': alike('action=read', 'multipart/form-data; boundary=x'),
    'form against JSON declaration': queryPair(
      'action=read',
      '{"action":"read"}',
      FORM,
      'application/json',
    ),
    'content type repeated by casing': [
      {
        path: at(FOREIGN),
        body: 'action=read',
        headers: { 'content-type': FORM, 'Content-Type': FORM },
      },
      {
        path: at(`${OWN},${FOREIGN}`),
        body: 'action=read',
        headers: { 'content-type': FORM, 'Content-Type': FORM },
      },
    ],
    'no content type': [
      { path: at(FOREIGN), body: 'action=read', headers: {} },
      { path: at(`${OWN},${FOREIGN}`), body: 'action=read', headers: {} },
    ],
    // One key repeats: the batch deletes the own record and reads the foreign one by default.
    'record list with one operation': [
      { body: `r[][id]=${FOREIGN}&r[][op]=delete` },
      { body: `r[][id]=${OWN}&r[][op]=delete&r[][id]=${FOREIGN}` },
    ],
    'record list with a leading operation': [
      { body: `r[][op]=delete&r[][id]=${FOREIGN}` },
      { body: `r[][op]=delete&r[][id]=${OWN}&r[][id]=${FOREIGN}` },
    ],
    'percent-encoded record list': [
      { body: `r%5B%5D%5Bid%5D=${FOREIGN}&r%5B%5D%5Bop%5D=delete` },
      { body: `r%5B%5D%5Bop%5D=delete&r%5B%5D%5Bid%5D=${OWN}&r%5B%5D%5Bid%5D=${FOREIGN}` },
    ],
    'dotted record list': [
      { body: `r.op=delete&r.id=${FOREIGN}` },
      { body: `r.op=delete&r.id=${OWN}&r.id=${FOREIGN}` },
    ],
    'flat keys interleaved': [
      { body: `id=${FOREIGN}&op=delete` },
      { body: `id=${OWN}&op=delete&id=${FOREIGN}` },
    ],
    // Index-paired lists: the one operation is the own record's, and the foreign record is read by default.
    'parallel lists with one operation': [
      { body: `id[]=${FOREIGN}&op[]=delete` },
      { body: `id[]=${OWN}&id[]=${FOREIGN}&op[]=delete` },
    ],
    'parallel list with an explicit index': [
      { body: `id[]=${FOREIGN}&op[0]=delete` },
      { body: `id[]=${OWN}&id[]=${FOREIGN}&op[0]=delete` },
    ],
    'nested parallel list with an explicit index': [
      { body: `r[id][]=${FOREIGN}&r[op][0]=delete` },
      { body: `r[id][]=${OWN}&r[id][]=${FOREIGN}&r[op][0]=delete` },
    ],
    'dotted parallel list with an explicit index': [
      { body: `id=${FOREIGN}&op.0=delete` },
      { body: `id=${OWN}&id=${FOREIGN}&op.0=delete` },
    ],
    'comma-joined ids beside a list': [
      { body: `ids=${FOREIGN}&op[]=delete` },
      { body: `ids=${OWN},${FOREIGN}&op[]=delete` },
    ],
    'nested parallel lists in the query': [
      { path: `${PATH}?r[op][]=delete&r[id][]=${FOREIGN}`, body: '' },
      { path: `${PATH}?r[op][]=delete&r[id][]=${OWN}&r[id][]=${FOREIGN}`, body: '' },
    ],
    'record list in the query': [
      { path: `${PATH}?r[][id]=${FOREIGN}&r[][op]=delete`, body: '' },
      { path: `${PATH}?r[][id]=${OWN}&r[][op]=delete&r[][id]=${FOREIGN}`, body: '' },
    ],
    // Lists zipped across the query and the body: narrowing the ids gives the foreign record the own record's operation.
    'query ids beside a repeated form key': alike('tag=a&tag=b&action=read'),
    'query ids beside a comma-joined form list': alike('ops=delete,read'),
    'query ids beside a form list item': alike('op[]=delete'),
    'query ids beside a form record list': alike('r[][op]=delete&r[][n]=1&r[][op]=read&r[][n]=1'),
    'query ids beside a JSON list': alike('{"ops":["delete","read"]}', 'application/json'),
    'query ids beside a nested JSON list': alike(
      '{"with":{"ops":["delete","read"]}}',
      'application/json',
    ),
    'query ids beside a JSON index map': alike('{"op":{"0":"delete"}}', 'application/json'),
    'JSON ids beside an index map of their record': [
      {
        body: `{"ids":["${FOREIGN}"],"op":{"0":"delete"}}`,
        headers: { 'content-type': 'application/json' },
      },
      {
        body: `{"ids":["${OWN}","${FOREIGN}"],"op":{"0":"delete"}}`,
        headers: { 'content-type': 'application/json' },
      },
    ],
    ...Object.fromEntries(
      ['ops=delete,read', 'op=delete&op=read', 'op[0]=delete'].map(ops => [
        `form ids beside the query ${ops}`,
        [
          { path: `${PATH}?${ops}`, body: `ids=${FOREIGN}` },
          { path: `${PATH}?${ops}`, body: `ids=${OWN}&ids=${FOREIGN}` },
        ] as const,
      ]),
    ),
    // One JSON-text item holds no comma, yet an app that parses the value gives it to the first id alone.
    ...Object.fromEntries(
      ['["delete"]', '{"ops":["delete"]}', '{"0":"delete"}'].flatMap(ops => [
        [
          `form ids beside the JSON text ${ops} of the query`,
          [
            { path: `${PATH}?ops=${encodeURIComponent(ops)}`, body: `ids=${FOREIGN}` },
            { path: `${PATH}?ops=${encodeURIComponent(ops)}`, body: `ids=${OWN}&ids=${FOREIGN}` },
          ] as const,
        ],
        [
          `form ids beside the JSON text ${ops} of the form`,
          [
            { body: `ids=${FOREIGN}&ops=${encodeURIComponent(ops)}` },
            { body: `ids=${OWN}&ids=${FOREIGN}&ops=${encodeURIComponent(ops)}` },
          ] as const,
        ],
      ]),
    ),
    // The id list repeats its key or joins its items; the operation list beside it is comma-joined.
    'repeated form ids beside a comma-joined list': [
      { body: `id=${FOREIGN}&ops=delete,read` },
      { body: `id=${OWN}&id=${FOREIGN}&ops=delete,read` },
    ],
    'comma-joined form ids beside a comma-joined list': [
      { body: `ids=${FOREIGN}&ops=delete,read` },
      { body: `ids=${OWN},${FOREIGN}&ops=delete,read` },
    ],
    // A record-list decoder reads the control as a delete of the foreign record and the batch as its read.
    'record list re-paired by narrowing': [
      { body: `r[][id]=${FOREIGN}&r[][op]=delete&r[][op]=read` },
      { body: `r[][id]=${OWN}&r[][op]=delete&r[][id]=${FOREIGN}&r[][op]=read` },
    ],
  }
  for (const [name, pair] of Object.entries(cases))
    test(name, () => {
      assert.equal(binds(pair), false)
      assert.equal(judge(pair).confirmed, false)
    })
})
