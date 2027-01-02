/**
 * `header_contract` open-redirect settlement relays the kernel's unmet round `Before` diff: a reject resting on the
 * round host order (`redirect_control_before_variant`) carries the obligation's typed arm citation as the round
 * result's `citations`, resolving to exactly those recorded arms. A confirming round and a reject that rests on no
 * order leg carry none.
 */
import { newRoundChoreographyState } from '../src/server/verify/coding-prove/choreography/round-choreography-state.ts'
import { newRoundOrderClock } from '../src/server/verify/coding-prove/prove-host-order.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { mintCanaryOrigin } from '../src/server/verify/coding-prove/prove-host-mints-nonauthz.ts'
import { citedIdsOf } from '../src/server/verify/coding-prove/prove-rejection-facts.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { testProveHostCore } from './helpers/prove-host-test-ports.ts'
import { assertNoPageRendered } from './helpers/real-prove-host-a.ts'
import { settlePrepared } from './helpers/settle-prepared-arm.ts'

const ORIGIN = 'https://qa-host.invalid'
const FORM = { 'content-type': 'text/plain', origin: 'null', 'sec-fetch-site': 'cross-site' }

interface Arm {
  readonly id: string
  readonly role: 'variant' | 'control'
  readonly seq: number
  readonly next: string
  readonly location: string
}

function round(arms: (canary: string) => readonly Arm[]) {
  const state = {
    choreography: newRoundChoreographyState(),
    hostClock: newRoundOrderClock(),
    round: 1,
    exchanges: [] as unknown[],
    canaries: [],
    mints: new Map(),
    deferred: [] as (() => void)[],
    seq: 0,
  } as unknown as RoundState
  const canary = mintCanaryOrigin(state, 'redirectCanary')
  const exchanges = arms(canary).map(a => {
    const body = `next=${encodeURIComponent(a.next)}`
    return {
      exchangeId: a.id,
      seq: a.seq,
      origin: ORIGIN,
      method: 'POST',
      path: '/go',
      pathAndQuery: '/go',
      query: {},
      rawRequestUrl: `${ORIGIN}/go`,
      rawRequestHeaders: FORM,
      rawRequestBody: body,
      requestHeaders: FORM,
      requestBody: body,
      requestJson: null,
      status: 302,
      responseHeaders: { location: a.location },
      responseBody: '',
      responseJson: null,
      actorPersona: 'anonymous',
      actorTenant: '',
      actorRole: '',
      credentialFingerprint: '',
      roleTag: a.role,
      usedHandles: [] as string[],
    }
  })
  ;(state as unknown as { exchanges: unknown[] }).exchanges = exchanges
  const counters: string[] = []
  const core = testProveHostCore({
    runId: 'run-header-contract-citation-relay',
    targetOrigin: ORIGIN,
    onCounter: c => void counters.push(c),
  })
  return { core, state, exchanges, counters }
}

const settle = async (arms: (canary: string) => readonly Arm[]) => {
  const { core, state, exchanges, counters } = round(arms)
  const r = await settlePrepared(core, state, {
    oracle: 'header_contract',
    mode: 'open_redirect',
    script: '',
  })
  assertNoPageRendered(counters)
  return { r, exchanges }
}

const variant = (c: string): Arm => ({
  id: 'redir-variant',
  role: 'variant',
  seq: 1,
  next: `${c}/x`,
  location: `${c}/x`,
})
const control = (seq: number): Arm => ({
  id: 'redir-control',
  role: 'control',
  seq,
  next: '/home',
  location: '/home',
})

describe('header_contract settlement relays the round Before obligation citation', () => {
  it('a control completing before the variant rejects with the cited recorded arms', async () => {
    for (const seq of [0, 1]) {
      const { r, exchanges } = await settle(c => [control(seq), variant(c)])
      assert.equal(r.confirmed, false)
      assert.equal(r.reasonCode, 'redirect_control_before_variant')
      assert.deepEqual(r.citations, {
        role: 'obligation_arm',
        exchangeIds: ['redir-variant', 'redir-control'],
        scope: 'in_window',
      })
      const armTags = citedIdsOf(r.citations, 'obligation_arm').map(
        id => exchanges.find(e => e.exchangeId === id)?.roleTag,
      )
      assert.deepEqual(armTags, ['variant', 'control'], 'the cited arms resolve to recorded steps')
    }
  })

  it('a confirming round and a reject resting on no order leg carry no citation', async () => {
    const ok = await settle(c => [variant(c), control(2)])
    assert.equal(ok.r.confirmed, true, ok.r.hint ?? ok.r.reasonCode)
    assert.equal(Object.hasOwn(ok.r, 'citations'), false)
    const unbound = await settle(c => [
      variant(c),
      { ...control(2), location: `${c}/x`, next: `${c}/x` },
    ])
    assert.equal(unbound.r.confirmed, false)
    assert.notEqual(unbound.r.reasonCode, 'redirect_control_before_variant')
    assert.equal(Object.hasOwn(unbound.r, 'citations'), false)
  })
})
