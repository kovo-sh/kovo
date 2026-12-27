/**
 * `header_contract` open_redirect round isolation on `user.fetch` arms: the kernel's round transcript holds only the
 * round's `user.fetch` exchanges, never a script page's traffic, so a root script page that navigated in the round
 * (e.g. one storing the canary landing before the variant and resetting it before the control) fails closed. A round
 * with no script page still confirms.
 */
import { newRoundChoreographyState } from '../src/server/verify/coding-prove/choreography/round-choreography-state.ts'
import { newRoundOrderClock } from '../src/server/verify/coding-prove/prove-host-order.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { LiveNavCustody } from '../src/server/boundary/browser/scoped-browser-live-page-types.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { mintCanaryOrigin } from '../src/server/verify/coding-prove/prove-host-mints-nonauthz.ts'
import { roundLiveEntry } from '../src/server/verify/coding-prove/prove-live-nav-arms.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { settlePrepared } from './helpers/settle-prepared-arm.ts'

const ORIGIN = 'https://qa-host.invalid'
const FORM = { 'content-type': 'text/plain', origin: 'null' }

const exchangeOf = (id: string, role: 'variant' | 'control', seq: number, next: string) => {
  const body = `next=${encodeURIComponent(next)}`
  return {
    exchangeId: id,
    seq,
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
    responseHeaders: { location: next },
    responseBody: '',
    responseJson: null,
    actorPersona: 'anonymous',
    actorTenant: '',
    actorRole: '',
    credentialFingerprint: '',
    roleTag: role,
    usedHandles: [] as string[],
  }
}

/** A script page lease whose entry never commits (its traffic is outside the kernel's round transcript either way). */
const uncommitted = { brokeredEntry: () => null } as unknown as LiveNavCustody

async function settle(sidePages: number) {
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
  const enter = roundLiveEntry(state)
  for (let i = 0; i < sidePages; i++) await enter('anonymous', uncommitted, async () => undefined)
  ;(state as unknown as { exchanges: unknown[] }).exchanges = [
    exchangeOf('redir-variant', 'variant', 1, `${canary}/x`),
    exchangeOf('redir-control', 'control', 2, '/home'),
  ]
  const core = {
    runId: 'run-header-contract-http-arms-side-page',
    targetOrigin: ORIGIN,
    evidence: { kind: 'unbound', reason: 'test' },
    kernelSnapshots: { kind: 'unbound', reason: 'test' },
    onCounter: () => undefined,
  } as unknown as ProveHostCore
  return settlePrepared(core, state, {
    oracle: 'header_contract',
    mode: 'open_redirect',
    script: '',
  })
}

describe('header_contract open_redirect user.fetch arms fail closed on side script pages', () => {
  it('confirms with no script page in the round', async () => {
    const r = await settle(0)
    assert.equal(r.confirmed, true, r.hint ?? r.reasonCode)
  })

  it('rejects when any root script page navigated in the round', async () => {
    for (const n of [1, 2]) {
      const r = await settle(n)
      assert.equal(r.confirmed, false, String(n))
      assert.equal(r.reasonCode, 'redirect_http_arms_side_page')
    }
  })
})
