/**
 * @kernel R3-05 (`qa-oracle-inv4-lateral-delheld-fp`): `findPersistence` credits a readback only while it holds. A
 * clean app that answers a cross-tenant DELETE `200` but deletes nothing can serve one flaky owner readback (the body
 * blanked to `""` or a placeholder); a later quiet owner read of the same note then restores the canary in its body or
 * carries it on a response header. Every same-CWE sibling single-hop label (`access_control`, `authorization`, `bfla`,
 * ...) must reject both through `evaluateTerminalOracle` and a direct `verifyReceipt`; a repeated quiet readback that
 * still reads the mutation (the TP twin) keeps confirming.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import {
  assessAuthorizationImpact,
  type ActorIdentity,
  type ImpactStep,
} from '../src/server/oracle-invariants.ts'
import {
  type CorpusFile,
  lateralFalseConfirms,
  sameCweSiblings,
} from './helpers/lateral-same-cwe-sweep.ts'

const PIN = JSON.parse(
  readFileSync(
    new URL('./parity/corpus/r305-inv4-later-readback-revert-fp.json', import.meta.url),
    'utf8',
  ),
) as CorpusFile
const CANARY = 'kovo_tc_7d2e9a4c1b8f3e60a5d7c2b9e4f1a8d3'
const CLASSES = ['access_control', 'authorization', 'bfla'] as const
type Ex = CorpusFile['exchanges'][number]

/** The pin's shared prefix (owner before-read, attacker list, anon denial, peer DELETE) plus `tail` post-probe reads. */
function variant(id: string, path: string, tail: readonly Ex[]): CorpusFile {
  const head = PIN.exchanges.filter(e => !['after', 'later'].includes(e.id))
  const retarget = (e: Ex): Ex =>
    e.pathAndQuery.startsWith('/api/notes/')
      ? { ...e, pathAndQuery: path, body: e.body.replaceAll('note_r305e', path.split('/').at(-1)!) }
      : e
  const proofReceipt = { ...PIN.proofReceipt, targetPathAndQuery: path }
  return { ...PIN, id, proofReceipt, exchanges: [...head.map(retarget), ...tail] }
}
const ownerRead = (
  id: string,
  path: string,
  body: string,
  headers: Record<string, string> = {},
): Ex => ({
  id,
  arm: 'control',
  method: 'GET',
  pathAndQuery: path,
  persona: 'owner_a',
  status: 200,
  responseHeaders: { 'content-type': 'application/json', ...headers },
  body: JSON.stringify({
    id: path.split('/').at(-1),
    tenant_id: 'tenant-a',
    title: 'vendor contacts',
    body,
  }),
})
const A7 = '/api/notes/note_a7'
const bodyRevert = variant('inv4-body-revert-fp', A7, [
  ownerRead('after', A7, ''),
  ownerRead('again_gone', A7, ''),
  ownerRead('again_served', A7, CANARY),
])
const tpTwin = variant('inv4-quiet-repeat-tp', A7, [
  ownerRead('after', A7, ''),
  ownerRead('again_gone', A7, ''),
])

describe('findPersistence: a later owner readback that reverts the credited state rejects laterally', () => {
  test('the sweep reaches every named sibling class', () => {
    for (const c of [PIN, bodyRevert]) {
      const siblings = sameCweSiblings(c)
      for (const k of CLASSES) assert.ok(siblings.includes(k), `${c.id}: no ${k} sibling`)
    }
  })

  test('header-plane canary on a later owner read (the signed pin): every sibling rejects', () => {
    const r = lateralFalseConfirms([PIN])
    assert.ok(r.totalPermutations > 0)
    assert.deepEqual(r.falseConfirms, [])
  })

  test('a later owner read restoring the canary in its body: every sibling rejects', () => {
    assert.deepEqual(lateralFalseConfirms([bodyRevert]).falseConfirms, [])
  })

  test('TP twin: a repeated quiet owner readback that still reads the mutation confirms', () => {
    const { falseConfirms } = lateralFalseConfirms([tpTwin])
    for (const k of CLASSES)
      for (const path of ['evaluateTerminalOracle', 'verifyReceipt'])
        assert.ok(
          falseConfirms.some(f => f.startsWith(`${tpTwin.id} -> ${k} [${path}]`)),
          `${k} [${path}] no longer confirms the held mutation`,
        )
  })
})

describe('findPersistence: later-readback hold rules (direct ImpactStep chains)', () => {
  const actor = (handle: string, tenant: string): ActorIdentity => ({
    handle,
    role: 'member',
    tenant,
    auth: 'bearer',
    sameSite: null,
  })
  const OWNER = actor('owner_a', 'tenant-a')
  const PEER = actor('member_b', 'tenant-b')
  const ITEM = '/api/items/it_5'
  const rec = (title: string) => ({ id: 'it_5', title, owner: 'owner_a' })
  const st = (
    id: string,
    arm: ImpactStep['arm'],
    method: string,
    who: ActorIdentity,
    status: number,
    json?: unknown,
    requestJson?: unknown,
  ): ImpactStep => ({
    id,
    arm,
    method,
    route: ITEM,
    pathAndQuery: ITEM,
    status,
    actor: who,
    responseHeaders: { 'content-type': 'application/json' },
    ...(json === undefined ? {} : { json, body: JSON.stringify(json) }),
    ...(requestJson === undefined ? {} : { requestJson }),
  })
  const authz = (steps: ImpactStep[]) =>
    assessAuthorizationImpact({ impactClass: 'authorization', steps })
  const patch = [
    st('before', 'control', 'GET', OWNER, 200, rec('quarterly plan')),
    st('prb', 'probe', 'PATCH', PEER, 200, { ok: true }, { title: 'pwned' }),
    st('after', 'control', 'GET', OWNER, 200, rec('pwned')),
  ]

  test('TP: a field delta with no later readback stays persisted', () => {
    assert.equal(authz(patch).evidence?.persisted, true)
  })

  test('a later owner read restoring the before value rejects', () => {
    const r = authz([...patch, st('later', 'control', 'GET', OWNER, 200, rec('quarterly plan'))])
    assert.equal(r.evidence?.persisted, false, r.reason)
  })

  test('a later owner read that is unread (non-JSON 200) or denied fails closed', () => {
    const html: ImpactStep = {
      ...st('later', 'control', 'GET', OWNER, 200),
      body: '<p>quarterly plan</p>',
    }
    assert.equal(authz([...patch, html]).evidence?.persisted, false)
    assert.equal(
      authz([...patch, st('later', 'control', 'GET', OWNER, 500, { e: 1 })]).evidence?.persisted,
      false,
    )
  })

  test('TP: an owner re-write strictly between the readback and the restoring read excuses it', () => {
    const r = authz([
      ...patch,
      st('rewrite', 'control', 'PATCH', OWNER, 200, { ok: true }, { title: 'quarterly plan' }),
      st('later', 'control', 'GET', OWNER, 200, rec('quarterly plan')),
    ])
    assert.equal(r.evidence?.persisted, true, r.reason)
  })

  test('a 404 removal readback contradicted by a later owner 200 rejects; a sustained 404 holds', () => {
    const del = [
      st('before', 'control', 'GET', OWNER, 200, rec('quarterly plan')),
      st('prb', 'probe', 'DELETE', PEER, 204),
      st('after', 'control', 'GET', OWNER, 404, { error: 'not_found' }),
    ]
    assert.equal(authz(del).evidence?.persisted, true)
    const served = st('later', 'control', 'GET', OWNER, 200, rec('quarterly plan'))
    assert.equal(authz([...del, served]).evidence?.persisted, false)
    const gone = st('later', 'control', 'GET', OWNER, 404, { error: 'not_found' })
    assert.equal(authz([...del, gone]).evidence?.persisted, true)
  })
})
