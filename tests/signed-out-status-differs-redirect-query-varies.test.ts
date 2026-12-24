/**
 * P1 candidate proof (over-veto): the signed-in GET answers 200, and each signed-out GET answers 302 to the same login
 * page with a different per-request query (`/login?rid=<random>`). The difference is in the status, and the status
 * repeats. Under the module's rule (repeated signed-out answers must agree "in the respect that differs"), the result
 * should be `differs`. Clean twin: a signed-out status that itself alternates (302, then 200) must stay `varies`.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { compareSignedOut } from '../src/server/boundary/auth/signed-out-differential.ts'
import type { CheckAnswer } from '../src/server/boundary/auth/signed-out-differential.ts'

const page = (status: number, redirectPath: string | null, text: string): CheckAnswer => ({
  status,
  redirectPath,
  body: { kind: 'complete', text },
  throttled: null,
})

async function compare(signedIn: CheckAnswer, signedOuts: readonly CheckAnswer[]) {
  const left = [...signedOuts]
  const result = await compareSignedOut(signedIn, {
    signedIn: () => Promise.reject(new Error('a status difference never asks signed in again')),
    signedOut: async () => {
      const next = left.shift()
      assert.ok(next, 'asked for more signed-out answers than scripted')
      return next
    },
  })
  assert.equal(left.length, 0, 'every scripted signed-out answer was asked for')
  return result.kind
}

const dashboard = page(200, null, '<h1>Dashboard for ada</h1>')

test('TP twin: a stable 200-vs-302 difference counts even when the login redirect carries a per-request id', async () => {
  const kind = await compare(dashboard, [
    page(302, '/login?rid=7f3a91c2', ''),
    page(302, '/login?rid=b04e5d18', ''),
  ])
  assert.equal(kind, 'differs')
})

test('clean twin: a signed-out status that alternates proves no session', async () => {
  const kind = await compare(dashboard, [
    page(302, '/login?rid=7f3a91c2', ''),
    page(200, null, '<h1>Welcome</h1>'),
  ])
  assert.equal(kind, 'varies')
})
