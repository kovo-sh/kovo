/**
 * `remediation_mutation_idempotent` says a patch ignored the retested write. Only reads of the object that write
 * addressed can show it: an unrelated pair of reads around the write stays `oracle_disagreement`.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { verifyReceipt } from '../src/server/proof-receipt.ts'
import { deriveImpactRemediationCode } from '../src/server/retry-governor.ts'
import { buildProofReceipt } from './helpers/proof-receipt-fixture.ts'

const ORIGIN = 'https://app.example.invalid'
const MEMBER = { id: 'acct_7001', role: 'member', displayName: 'Alice' }

function step(
  over: Partial<ImpactStep> & Pick<ImpactStep, 'id' | 'arm' | 'method'>,
  path: string,
  handle = 'alice',
): ImpactStep {
  return {
    route: path,
    pathAndQuery: path,
    status: 200,
    actor: { handle, role: 'member', tenant: 'acme', auth: 'bearer', sameSite: null },
    ...over,
  }
}
const read = (id: string, path: string, json: unknown, handle?: string) =>
  step({ id, arm: 'control', method: 'GET', json, body: JSON.stringify(json) }, path, handle)
const write = (path: string, over: Partial<ImpactStep> = {}) =>
  step(
    {
      id: 'probe',
      arm: 'probe',
      method: 'PATCH',
      requestJson: { role: 'admin' },
      json: MEMBER,
      ...over,
    },
    path,
  )
const code = (steps: ImpactStep[]) => deriveImpactRemediationCode('mass_assignment', steps)

function receiptCode(steps: ImpactStep[]) {
  const target = steps.find(s => s.arm === 'probe')!
  const res = verifyReceipt(
    buildProofReceipt({
      vulnClass: 'mass_assignment',
      target: { origin: ORIGIN, method: target.method, pathAndQuery: target.pathAndQuery! },
      exchangeIds: steps.map(s => s.id),
      claimedDelta: 'role member -> admin',
    }),
    { entries: steps.map(s => ({ exchangeId: s.id, origin: ORIGIN, step: s })) },
  )
  assert.equal(res.confirmed, false)
  return res.failureCode
}

test('a clean fix, read back on the written object, is still idempotent', () => {
  const path = '/api/accounts/acct_7001'
  const steps = [read('before', path, MEMBER), write(path), read('after', path, MEMBER)]
  assert.equal(code(steps), 'remediation_mutation_idempotent')
  assert.equal(receiptCode(steps), 'remediation_mutation_idempotent')
})

test('unrelated reads around the write never mark it fixed', () => {
  const settings = '/api/settings'
  const steps = [
    read('before', settings, { theme: 'dark' }),
    write('/api/accounts/acct_7001'),
    read('after', settings, { theme: 'dark' }),
  ]
  assert.equal(code(steps), 'oracle_disagreement')
  assert.equal(receiptCode(steps), 'oracle_disagreement')
})

test('another object behind the same route template or query never marks it fixed', () => {
  const sibling = { ...MEMBER, id: 'acct_7002' }
  const route = '/api/accounts/:id'
  const onRoute = (s: ImpactStep) => ({ ...s, route })
  const other = '/api/accounts/acct_7002'
  assert.equal(
    code(
      [
        read('before', other, sibling),
        write('/api/accounts/acct_7001'),
        read('after', other, sibling),
      ].map(onRoute),
    ),
    'oracle_disagreement',
  )
  const byQuery = '/api/account?id=7002'
  assert.equal(
    code([
      read('before', byQuery, sibling),
      write('/api/account?id=7001'),
      read('after', byQuery, sibling),
    ]),
    'oracle_disagreement',
  )
})

test('an unrelated read next to the write does not hide the bound readbacks', () => {
  const path = '/api/accounts/acct_7001'
  const noise = (id: string, n: number) => read(id, '/api/notifications', { unread: n })
  const bracket = (after: unknown) => [
    read('before', path, MEMBER),
    noise('n1', 1),
    write(path),
    noise('n2', 1),
    read('after', path, after),
  ]
  assert.equal(code(bracket(MEMBER)), 'remediation_mutation_idempotent')
  assert.equal(code(bracket({ ...MEMBER, role: 'admin' })), 'oracle_disagreement')
})

test("another persona's read of a caller-scoped path says nothing about the write", () => {
  const me = '/api/account/profile'
  const bracket = (handle: string) => [
    read('before', me, MEMBER, handle),
    write(me),
    read('after', me, MEMBER, handle),
  ]
  assert.equal(code(bracket('bob')), 'oracle_disagreement')
  assert.equal(code(bracket('alice')), 'remediation_mutation_idempotent')
})

test("the owner's reads of the record the path names still show a clean fix", () => {
  const path = '/api/accounts/acct_7001'
  const bracket = (after: unknown) => [
    read('before', path, MEMBER, 'bob'),
    write(path),
    read('after', path, after, 'bob'),
  ]
  const enveloped = { data: MEMBER }
  assert.equal(
    code([read('b', path, enveloped, 'bob'), write(path), read('a', path, enveloped, 'bob')]),
    'remediation_mutation_idempotent',
  )
  assert.equal(code(bracket(MEMBER)), 'remediation_mutation_idempotent')
  assert.equal(code(bracket({ ...MEMBER, role: 'admin' })), 'oracle_disagreement')
})

test('every acknowledged write needs its own readbacks: one ignored write never vouches for another', () => {
  const [first, second] = ['/api/accounts/acct_7001', '/api/accounts/acct_7002']
  const sibling = { ...MEMBER, id: 'acct_7002' }
  const ignored = [read('b1', first, MEMBER), write(first), read('a1', first, MEMBER)]
  const again = (path: string) => write(path, { id: 'probe2' })
  const unread = [...ignored, again(second)]
  assert.equal(code(unread), 'oracle_disagreement')
  assert.equal(receiptCode(unread), 'oracle_disagreement')
  const landed = { ...MEMBER, role: 'admin' }
  assert.equal(code([...ignored, again(first), read('a2', first, landed)]), 'oracle_disagreement')

  const bothRead = [read('b2', second, sibling), ...unread, read('a2', second, sibling)]
  assert.equal(code(bothRead), 'remediation_mutation_idempotent')
  assert.equal(receiptCode(bothRead), 'remediation_mutation_idempotent')
  const sameObject = [
    read('b', first, MEMBER),
    write(first),
    again(first),
    read('a', first, MEMBER),
  ]
  assert.equal(code(sameObject), 'remediation_mutation_idempotent')
})
