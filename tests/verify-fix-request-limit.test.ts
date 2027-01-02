/**
 * "Verify Fix" on a missing request limit: the app's own 429 on the limited request is the repair, any other 429 is not.
 * The app is the only stand-in (`helpers/verify-fix-scan.ts`).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { isLimitRefusal } from '../src/server/verify/coding-prove/retest-limit-refusal.ts'
import { REQUEST_LIMIT, scanOf } from './helpers/verify-fix-scan.ts'

test('the request limit is repaired: "Verify Fix" says fixed', async t => {
  const { app, confirm, verifyFix } = await scanOf(t)
  const finding = await confirm(REQUEST_LIMIT)
  app.state.isRepaired = true
  const { verdict, why } = await verifyFix(finding)
  // The repaired app answers the probe 429, as it should.
  assert.equal(verdict, 'fixed', why)
})

test('works: the request limit is still open, and "Verify Fix" says so without waiting out a 429', async t => {
  const { confirm, verifyFix } = await scanOf(t)
  const { verdict, why } = await verifyFix(await confirm(REQUEST_LIMIT))
  assert.equal(verdict, 'reproduced', why)
})

test('another page of the app is throttled too: "Verify Fix" does not say fixed', async t => {
  const { app, confirm, verifyFix } = await scanOf(t)
  const finding = await confirm(REQUEST_LIMIT)
  app.state.isRepaired = true
  app.state.isProfileLimited = true
  const { verdict, why } = await verifyFix(finding)
  assert.equal(verdict, 'inconclusive', why)
})

test('a limit that was used up before the retest: "Verify Fix" does not say fixed', async t => {
  const { app, confirm, verifyFix } = await scanOf(t)
  const finding = await confirm(REQUEST_LIMIT)
  app.state.isReportShut = true
  const { verdict, why } = await verifyFix(finding)
  assert.equal(verdict, 'inconclusive', why)
  assert.match(why, /used up/)
})

test('a 429 counts only between two 429s, and only for a request-limit proof', () => {
  const round = (...statuses: number[]) => ({
    timeline: statuses.map((status, i) => ({
      ...{
        exchangeId: `x${i}`,
        persona: 'mia',
        method: 'GET',
        path: '/r',
        wireRoute: '/r',
        status,
      },
    })),
  })
  const notLifted = 'stated_limit_varied_not_allowed'
  assert.equal(isLimitRefusal(notLifted, round(429, 429, 429), 'x1'), true)
  assert.equal(isLimitRefusal(notLifted, round(403, 429, 403), 'x1'), false)
  assert.equal(isLimitRefusal(notLifted, round(429, 500, 429), 'x1'), false)
  assert.equal(isLimitRefusal(notLifted, round(429, 429, 429), null), false)
  assert.equal(isLimitRefusal('probe_not_ok', round(429, 429, 429), 'x1'), false)
  assert.equal(isLimitRefusal('anti_abuse_valid_control_failed', round(401, 429), 'x1'), true)
  assert.equal(isLimitRefusal('anti_abuse_valid_control_failed', round(401, 500), 'x1'), false)
})
