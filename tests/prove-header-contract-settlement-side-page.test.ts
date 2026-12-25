/**
 * Script-page `open_redirect` round isolation: the kernel's round transcript never holds another script page's
 * traffic, so arms pair only when the variant and control are the round's only root script pages that navigated. A
 * canary-free side page (one that rewrites a stored landing preference between the arms) fails closed.
 */
import { newRoundOrderClock } from '../src/server/verify/coding-prove/prove-host-order.ts'
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { LiveNavCustody } from '../src/server/boundary/browser/scoped-browser-live-page-types.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import {
  pairScriptPageArms,
  roundLiveEntry,
} from '../src/server/verify/coding-prove/prove-live-nav-arms.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { openRedirectScriptPageRound } from '../src/server/verify/coding-prove/prove-header-contract-settlement.ts'

const CANARY = 'https://canary-r1.example.test'
const ORIGIN = 'http://app-a.test'

/** A lease whose entry committed `pathAndQuery` (body cut, so a 2-page pairing stops at the seal before the core). */
const custodyOf = (pathAndQuery: string | null): LiveNavCustody =>
  ({
    brokeredEntry: () =>
      pathAndQuery === null
        ? null
        : {
            exchangeRef: `ex-${pathAndQuery}`,
            exchange: {
              origin: ORIGIN,
              method: 'GET',
              pathAndQuery,
              status: 200,
              reqHeaders: {},
              respHeaders: {},
              body: '',
              bodyTruncated: true,
            },
          },
  }) as unknown as LiveNavCustody

const variantPath = `/login?next=${encodeURIComponent(`${CANARY}/landing`)}`

async function roundOf(paths: readonly (string | null)[]): Promise<RoundState> {
  const state = {
    hostClock: newRoundOrderClock(),
    exchanges: [],
    canaries: [],
    seq: 0,
  } as unknown as RoundState
  const enter = roundLiveEntry(state)
  for (const p of paths) await enter('anon', custodyOf(p), async () => undefined)
  return state
}

const UNBOUND_CUSTODY = () => ({ kind: 'unprojected', reason: 'fact_log_unbound' }) as const

const core = { onCounter: () => undefined } as unknown as ProveHostCore

test('variant + control only: pairing proceeds past the isolation check', async () => {
  const out = pairScriptPageArms(
    await roundOf([variantPath, '/login?next=%2Fhome']),
    CANARY,
    UNBOUND_CUSTODY,
  )
  assert.equal(out.kind === 'gap' && out.code, 'redirect_live_script_entry_unsealed')
})

test('a canary-free side page between the arms fails closed', async () => {
  for (const side of ['/settings', '/login?next=%2Fhome', null]) {
    const state = await roundOf([variantPath, side, '/login?next=%2Fhome'])
    const out = pairScriptPageArms(state, CANARY, UNBOUND_CUSTODY)
    assert.equal(out.kind === 'gap' && out.code, 'redirect_live_script_side_page', String(side))
  }
})

test('a side page before the variant fails closed under its typed pairing gap', async () => {
  const state = await roundOf(['/settings', variantPath, '/login?next=%2Fhome'])
  const out = openRedirectScriptPageRound(core, state, CANARY, () => {
    throw new Error('never sealed')
  })
  assert.equal(out.kind, 'gap')
  assert.equal(out.kind === 'gap' ? out.code : null, 'redirect_live_script_side_page')
})
