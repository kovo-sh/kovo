/**
 * QA-7D9F4030B (R3-05 n9 / n10): every single-hop arm rule binds its cited arms to the receipt target through
 * the one shared `receiptTargetGap` check (declared origin + method + route; fail closed on mismatch or omission).
 *
 *   n9:  the redirect rule returned before the impact rule's off-origin check, so a control/probe pair on a
 *        foreign origin confirmed an open redirect on the receipt target.
 *   n10: the evaluated-expression oracle bound probe/control to each other and to the target origin, but never
 *        to the target method or route, so a pair on another route confirmed on the declared target.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import {
  HostMintedOracle,
  verifyReceipt,
  type ReceiptTranscriptEntry,
} from '../src/server/proof-receipt.ts'
import { buildProofReceipt } from './helpers/proof-receipt-fixture.ts'
import { receiptTargetGap } from '../src/server/kernel/receipts/proof-receipt-6.ts'
import { buildHostSanitizedReceipt } from '../src/server/evidence-provenance.ts'

const ORIGIN = 'https://app.example.invalid'
const FOREIGN = 'https://other.example.invalid'

function step(
  o: Partial<ImpactStep> & Pick<ImpactStep, 'id' | 'arm' | 'method' | 'status' | 'route'>,
): ImpactStep {
  return {
    pathAndQuery: o.route,
    actor: { handle: 'alice', role: 'member', tenant: 'acme', auth: 'bearer', sameSite: null },
    ...o,
  }
}

type Target = { origin: string; method?: string; pathAndQuery?: string; param?: string }
const receiptFor = (target: Target, exchangeIds: string[], vulnClass: string) =>
  buildProofReceipt({ vulnClass, target, exchangeIds, claimedDelta: 'Target-binding fixture.' })
const sanitized = (target: Target, exchangeIds: string[]) =>
  buildHostSanitizedReceipt(receiptFor(target, exchangeIds, 'x'), exchangeIds)

const entry = (origin: string, s: ImpactStep): ReceiptTranscriptEntry => ({
  exchangeId: s.id,
  origin,
  step: s,
})

test('receiptTargetGap: binds origin, method and route, and fails closed on an undeclared target', () => {
  const e = entry(
    ORIGIN,
    step({
      id: 'a',
      arm: 'probe',
      method: 'get',
      status: 200,
      route: '/Login/',
      pathAndQuery: '/Login/?x=1',
    }),
  )
  assert.equal(
    receiptTargetGap(
      sanitized({ origin: ORIGIN, method: 'GET', pathAndQuery: '/login?y=2' }, ['a']),
      e,
    ),
    null,
  )
  const gaps = [
    { origin: ORIGIN, pathAndQuery: '/login' },
    { origin: ORIGIN, method: 'GET' },
    { origin: FOREIGN, method: 'GET', pathAndQuery: '/login' },
    { origin: ORIGIN, method: 'POST', pathAndQuery: '/login' },
    { origin: ORIGIN, method: 'GET', pathAndQuery: '/logout' },
  ]
  for (const target of gaps)
    assert.ok(receiptTargetGap(sanitized(target, ['a']), e), JSON.stringify(target))
  // An absolute-URL request target on a foreign origin is an origin claim even without a stamped origin.
  const abs = {
    exchangeId: 'b',
    step: step({ id: 'b', arm: 'probe', method: 'GET', status: 200, route: `${FOREIGN}/login` }),
  }
  assert.ok(
    receiptTargetGap(
      sanitized({ origin: ORIGIN, method: 'GET', pathAndQuery: '/login' }, ['b']),
      abs,
    ),
  )
})

function redirectCase(armOrigin: string, target: Target) {
  const oracle = new HostMintedOracle()
  const runId = 'run-qa-7d9f-redir'
  const canary = oracle.mintRedirectCanary('canary.kovo.invalid', {
    runId,
    origin: armOrigin,
    method: 'GET',
    route: '/login',
    param: 'next',
    armRole: 'probe',
    exchangeId: 'prb',
  })
  const probeLocation = `https://${canary.host}/cb`
  const entries: ReceiptTranscriptEntry[] = [
    entry(
      armOrigin,
      step({
        id: 'ctl',
        arm: 'control',
        method: 'GET',
        status: 302,
        route: '/login',
        pathAndQuery: '/login?next=/home',
        responseHeaders: { location: '/home' },
      }),
    ),
    {
      ...entry(
        armOrigin,
        step({
          id: 'prb',
          arm: 'probe',
          method: 'GET',
          status: 302,
          route: '/login',
          pathAndQuery: `/login?next=${encodeURIComponent(probeLocation)}`,
          responseHeaders: { location: probeLocation },
        }),
      ),
      hostRedirectCanaryHost: canary.host,
      hostRedirectCanary: canary,
    },
  ]
  return verifyReceipt(
    receiptFor(target, ['ctl', 'prb'], 'open_redirect'),
    { runId, entries },
    { hostMintedOracle: oracle, runId },
  )
}

test('n9: redirect pair on a foreign origin never confirms on the receipt target; the on-target TP still does', () => {
  const declared = { origin: ORIGIN, method: 'GET', pathAndQuery: '/login', param: 'next' }
  const tp = redirectCase(ORIGIN, declared)
  assert.equal(tp.confirmed, true, tp.reason)
  const foreign = redirectCase(FOREIGN, declared)
  assert.equal(foreign.confirmed, false)
  assert.equal(foreign.rule, 'redirect')
  assert.match(foreign.reason, /origin does not match the receipt target/)
  const undeclared = redirectCase(ORIGIN, { origin: ORIGIN, param: 'next' })
  assert.equal(undeclared.confirmed, false)
  assert.match(undeclared.reason, /must declare a parseable origin, a method, and a route/)
})

function expressionCase(target: Target) {
  const oracle = new HostMintedOracle()
  const runId = 'run-qa-7d9f-expr'
  const bind = (id: string) => ({
    runId,
    origin: ORIGIN,
    method: 'GET',
    route: '/api/render',
    param: 'name',
    armRole: 'probe' as const,
    exchangeId: id,
  })
  const ch1 = oracle.mintExpressionChallenge('ssti', '*', bind('p1'))
  const ch2 = oracle.mintExpressionChallenge('ssti', '*', bind('p2'))
  const ctl = (id: string) =>
    entry(
      ORIGIN,
      step({
        id,
        arm: 'control',
        method: 'GET',
        status: 200,
        route: '/api/render',
        pathAndQuery: '/api/render?name=benign',
        body: 'Hello benign',
      }),
    )
  const prb = (id: string, ch: typeof ch1): ReceiptTranscriptEntry => ({
    ...entry(
      ORIGIN,
      step({
        id,
        arm: 'probe',
        method: 'GET',
        status: 200,
        route: '/api/render',
        pathAndQuery: `/api/render?name=${encodeURIComponent(`{{${ch.expressionSyntax}}}`)}`,
        body: `Hello ${ch.expectedOutput}`,
      }),
    ),
    hostExpressionChallenge: ch,
  })
  const entries = [ctl('c1'), prb('p1', ch1), ctl('c2'), prb('p2', ch2)]
  const transcript = { runId, hostExpressionChallenges: [ch1, ch2], entries }
  return verifyReceipt(receiptFor(target, ['c1', 'p1', 'c2', 'p2'], 'ssti'), transcript, {
    hostMintedOracle: oracle,
    runId,
  })
}

test('n10: evaluated-expression pair on another route or method never confirms on the declared target', () => {
  const tp = expressionCase({ origin: ORIGIN, method: 'GET', pathAndQuery: '/api/render?name=x' })
  assert.equal(tp.confirmed, true, tp.reason)
  assert.equal(tp.evidence?.hostMinted, true)
  for (const target of [
    { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/admin/settings' },
    { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/render' },
    { origin: ORIGIN },
  ]) {
    const v = expressionCase(target)
    assert.equal(v.confirmed, false, `${JSON.stringify(target)}: ${v.reason}`)
  }
})
