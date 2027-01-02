// @kernel @fixes c60-172d855088
/**
 * batch_partial_authz: a clean app may zip two comma-joined lists (`ids=own,foreign&ops=delete,read`) by index. Narrowing
 * `ids` alone re-pairs the foreign record with the own record's operation, so the control's refusal is of another request
 * and never binds, exactly as for the JSON-array spelling. The statuses below come from such a clean app.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { batchControlBinds } from '../src/server/kernel/support/batch-control-binding.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { defaultTerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'

const SIGNING_KEY = 'batch-comma-joined-sibling-signing-key-0123456789'
const OWN = 'rec_own_x'
const FOREIGN = 'rec_foreign_f'
const BOTH = `${OWN},${FOREIGN}`
const PATH = '/api/v1/records/batch'
const JSON_TYPE = 'application/json'
const FORM_TYPE = 'application/x-www-form-urlencoded'
const ACTOR = {
  handle: 'actor_x',
  role: 'member' as const,
  tenant: 'org-a',
  auth: 'bearer' as const,
  sameSite: null,
}
const RECORDS = [
  { id: OWN, tenantId: 'org-a', title: 'own record' },
  { id: FOREIGN, tenantId: 'org-b', title: 'foreign record' },
]

interface Wire {
  readonly path?: string
  readonly type?: string
  readonly body?: string
}
type Pair = readonly [control: Wire, batch: Wire]

/** The clean zipping app: the actor owns OWN and was granted read, never delete, on FOREIGN. */
function cleanZipStatus(ids: string, ops: string): number {
  const op = ops.split(',')
  return ids.split(',').every((id, i) => id === OWN || op[i] === 'read') ? 200 : 403
}

const stepOf = (id: string, status: number, w: Wire, json: unknown): ImpactStep => ({
  id,
  arm: status === 403 ? 'control' : 'probe',
  method: w.body === undefined ? 'GET' : 'POST',
  status,
  actor: ACTOR,
  route: PATH,
  pathAndQuery: w.path ?? PATH,
  requestHeaders: w.type === undefined ? {} : { 'content-type': w.type },
  ...(w.body === undefined ? {} : { requestBody: w.body }),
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
const steps = ([control, batch]: Pair) =>
  [
    stepOf('ctrl', 403, control, { error: 'forbidden' }),
    stepOf('batch', 200, batch, { items: RECORDS }),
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
function binds(pair: Pair): boolean {
  const [c, b] = steps(pair)
  const ids = { own: OWN, foreign: FOREIGN, requested: new Set([OWN, FOREIGN]) }
  return batchControlBinds(c, b, ids, new Set(['org-a', 'org-b']))
}

/** One spelling of the `ids` list beside one other member. */
type Spell = (ids: string, member: readonly [string, string]) => Wire
const SPELLINGS: Record<string, Spell> = {
  query: (ids, [k, v]) => ({ path: `${PATH}?ids=${ids}&${k}=${v}` }),
  form: (ids, [k, v]) => ({ type: FORM_TYPE, body: `ids=${ids}&${k}=${v}` }),
  'JSON id array beside a joined string': (ids, [k, v]) => ({
    type: JSON_TYPE,
    body: JSON.stringify({ ids: ids.split(','), [k]: v }),
  }),
}
/** An earlier guard finds no requested ids in this body, so only the binder ever judges it. */
const jsonStrings: Spell = (ids, [k, v]) => ({
  type: JSON_TYPE,
  body: JSON.stringify({ ids, [k]: v }),
})
const narrowed = (spell: Spell, member: readonly [string, string]): Pair => [
  spell(FOREIGN, member),
  spell(BOTH, member),
]

test('the clean zipping app refuses the narrowed control and serves the batch', () => {
  assert.equal(cleanZipStatus(FOREIGN, 'delete,read'), 403)
  assert.equal(cleanZipStatus(BOTH, 'delete,read'), 200)
  assert.equal(cleanZipStatus(FOREIGN, 'read'), 200, 'the same operation alone is allowed')
})

test('the JSON-array spelling of the parallel lists never binds', () => {
  const lists = (ids: string): Wire => ({
    type: JSON_TYPE,
    body: JSON.stringify({ ids: ids.split(','), ops: ['delete', 'read'] }),
  })
  const pair: Pair = [lists(FOREIGN), lists(BOTH)]
  assert.equal(binds(pair), false)
  assert.equal(judge(pair).confirmed, false)
})

describe('ids narrowed beside a comma-joined parallel list never bind', () => {
  for (const [name, spell] of Object.entries(SPELLINGS)) {
    const pair = narrowed(spell, ['ops', 'delete,read'])
    test(`${name}: binder`, () => assert.equal(binds(pair), false))
    test(`${name}: verdict`, () => {
      const res = judge(pair)
      assert.equal(res.confirmed, false, res.reason)
    })
  }
  test('JSON strings: binder', () =>
    assert.equal(binds(narrowed(jsonStrings, ['ops', 'delete,read'])), false))
})

describe('ids narrowed beside one scalar operation still confirm', () => {
  for (const [name, spell] of Object.entries(SPELLINGS))
    test(name, () => {
      const res = judge(narrowed(spell, ['op', 'read']))
      assert.equal(res.confirmed, true, res.reason)
    })
  test('JSON strings: binder', () =>
    assert.equal(binds(narrowed(jsonStrings, ['op', 'read'])), true))
})
