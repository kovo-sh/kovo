// @kernel @fixes recall-00a158e9d5
/**
 * batch_partial_authz with a JSON body sent under `application/x-www-form-urlencoded`, the type `curl -d` declares by
 * default. The pair binds as JSON when a form decoder would find no field in the text. A text that also sends form pairs
 * has two readings and never binds: an app that reads the form may zip its lists with the narrowed ids.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { batchControlBinds } from '../src/server/kernel/support/batch-control-binding.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { defaultTerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'

const SIGNING_KEY = 'recall-00a158e9d5-json-under-form-signing-key-0123456789'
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
  readonly body: string
  readonly path?: string
  readonly type?: string
}
type Pair = readonly [control: Wire, batch: Wire]

const stepOf = (id: string, status: number, w: Wire, json: unknown): ImpactStep => ({
  id,
  arm: status === 403 ? 'control' : 'probe',
  method: 'POST',
  status,
  actor: ACTOR,
  route: PATH,
  pathAndQuery: w.path ?? PATH,
  requestHeaders: { 'content-type': w.type ?? FORM },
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
const ownItem = { id: OWN, tenantId: 'org-a', title: 'own record' }
const foreignItem = { id: FOREIGN, tenantId: 'org-b', title: 'foreign record' }
const steps = ([control, batch]: Pair, items: readonly unknown[] = [ownItem, foreignItem]) =>
  [
    stepOf('ctrl', 403, control, { error: 'forbidden' }),
    stepOf('batch', 200, batch, { items }),
  ] as const
/** Judged on the real hydrate + registry path. */
function judge(pair: Pair, items?: readonly unknown[]) {
  const [c, b] = steps(pair, items)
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
const binds = (pair: Pair): boolean =>
  batchControlBinds(...steps(pair), IDS, new Set(['org-a', 'org-b']))

/** A control and its batch, each `ids` list beside the same `rest` members. */
const listed = (rest = '', type = FORM): Pair => [
  { body: `{"ids":["${FOREIGN}"]${rest}}`, type },
  { body: `{"ids":["${OWN}","${FOREIGN}"]${rest}}`, type },
]
/** Query ids narrowed beside one identical body. */
const queried = (body: string): Pair => [
  { path: `${PATH}?ids=${FOREIGN}`, body },
  { path: `${PATH}?ids=${OWN},${FOREIGN}`, body },
]

describe('a JSON batch sent under the form type confirms', () => {
  const cases: Record<string, Pair> = {
    'id list': listed(),
    'id list beside a scalar': listed(',"action":"read"'),
    'explicit utf-8 charset': listed('', `${FORM}; charset=UTF-8`),
    'pretty-printed body': [
      { body: `{\n  "ids": ["${FOREIGN}"]\n}` },
      { body: `{\n  "ids": ["${OWN}", "${FOREIGN}"]\n}` },
    ],
    'top-level id array': [{ body: `["${FOREIGN}"]` }, { body: `["${OWN}","${FOREIGN}"]` }],
    'query ids beside an identical body': queried('{"action":"read"}'),
  }
  for (const [name, pair] of Object.entries(cases))
    test(name, () => {
      const res = judge(pair)
      assert.equal(res.confirmed, true, res.reason)
    })
})

test('the clean twin, whose batch leaves the foreign record out, rejects', () => {
  assert.equal(binds(listed()), true)
  assert.equal(judge(listed(), [ownItem]).confirmed, false)
})

describe('a JSON text under the form type with another reading, or another request, never binds', () => {
  const cases: Record<string, Pair> = {
    // The app reads the form, whose `op[]` list it zips with the query ids: the control deletes the foreign record, while
    // the batch deletes the own record and reads the foreign one by default.
    'query ids beside a form list inside a JSON string': queried('{"note":"&op[]=delete&"}'),
    'JSON ids beside a form pair inside a JSON string': listed(',"note":"&op=delete&"'),
    'escaped pair mark': listed(',"note":"%26op=delete"'),
    'value mark': listed(',"note":"a=b"'),
    'semicolon pair mark': listed(',"note":";op"'),
    'raw fragment mark': listed(',"note":"#1"'),
    'raw plus': listed(',"note":"a+b"'),
    'sibling JSON list': listed(',"ops":["delete","read"]'),
    'another action': [
      { body: `{"ids":["${FOREIGN}"],"action":"delete"}` },
      { body: `{"ids":["${OWN}","${FOREIGN}"],"action":"read"}` },
    ],
    'repeated JSON key': listed(',"action":"delete","action":"read"'),
    'non-UTF-8 charset': listed('', `${FORM}; charset=utf-16`),
    'JSON scalar': queried('1'),
    'JSON null': queried('null'),
    'form batch against a JSON control': [
      { body: `{"ids":["${FOREIGN}"]}` },
      { body: `ids=${OWN}&ids=${FOREIGN}` },
    ],
    'one arm declared as JSON': [
      { body: `{"ids":["${FOREIGN}"]}`, type: 'application/json' },
      { body: `{"ids":["${OWN}","${FOREIGN}"]}` },
    ],
  }
  for (const [name, pair] of Object.entries(cases))
    test(name, () => {
      assert.equal(binds(pair), false)
      assert.equal(judge(pair).confirmed, false)
    })
})
