/**
 * A configured persona's new password (`passwordCanary`) reaches a disposable fork alone, on every plane: a page's fill,
 * its url, a cross-site page's text and a `kovo.ws` frame. The mint is armed before the round has a fork, so a target
 * whose pages no fork carries (a second approved origin) or whose checkout fails leaves the round live with the handle
 * in hand. Real round, fork ledger and page custody; the lab checkout and the socket are the only scripted edges.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { roundBrowserCustody } from '../src/server/verify/coding-prove/prove-browser-exec-settlement.ts'
import { scriptPageDialOf } from '../src/server/verify/coding-prove/prove-fork-universe.ts'
import type { NonceRecipient } from '../src/server/verify/coding-prove/prove-handle-subst.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import {
  mintPasswordCanary,
  nonAuthzMintLedgerOf,
} from '../src/server/verify/coding-prove/prove-host-mints-nonauthz.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { runProveWebsocket } from '../src/server/verify/coding-prove/prove-ws-dispatch.ts'
import { FORK_IDLE, FRESH_FORK_POD, NO_FORK_DB } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { openTestWriteSeal, unboundBrowserTraces } from './helpers/prove-browser-custody.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://127.0.0.1:4310'
const PARTNER = 'http://127.0.0.1:4311'
const CROSS_SITE: NonceRecipient = { kind: 'cross_site_page' }

/** A round holding the armed new password of the configured persona `ada`, before its first hop. */
function armedRound(allowedOrigins: readonly string[] = [ORIGIN]) {
  const dialed: ('fork' | 'live')[] = []
  const frames: string[] = []
  const core = buildProveHostCore({
    ...proveHostTestPorts(),
    ...{ runId: 'run-password-planes', targetOrigin: ORIGIN, allowedOrigins },
    personas: attestedPersonas([
      { id: 'ada', tenant: 'acme', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    send: async () => assert.fail('no HTTP hop in this round'),
    forkUniverse: {
      kind: 'bound',
      port: {
        forkability: forkableAtS0,
        fork: async () => ({
          kind: 'forked',
          fork: {
            ...{ forkId: 'kovo_fork_0000000000000001', origin: 'http://127.0.0.1:4390' },
            ...{ dbSnapshots: NO_FORK_DB, ...FRESH_FORK_POD, ...FORK_IDLE },
            fsSentinel: { kind: 'not_armed' },
            dispose: async () => undefined,
          },
        }),
      },
    },
    sendWebsocket: {
      kind: 'bound',
      send: async (_persona, req, _quiesce, _id, _round, forkDial) => {
        dialed.push(forkDial === null ? 'live' : 'fork')
        frames.push(...(req.sendMessages ?? []).map(String))
        throw new Error('the socket edge ends here')
      },
    },
  })
  const { state } = openRoundSandbox(
    ...([core, 1, 1, { args: {} }, new Set<string>(), new Map()] as const),
    [],
    PROOF_ROUND_IO,
    null,
  )
  const minted = mintPasswordCanary(core, state, { persona: 'ada' })
  assert.ok(minted.kind === 'armed')
  const { value: password } = nonAuthzMintLedgerOf(state).passwordCanaries[0]!.mint
  const custody = roundBrowserCustody(state, ORIGIN, unboundBrowserTraces(), openTestWriteSeal)
  const ws = (origin: string, value: string) =>
    runProveWebsocket(
      core,
      ['ada', { url: `${origin}/socket`, messages: [{ op: 'set_password', value }] }],
      state,
    )
  return { core, state, handle: minted.value, password, custody, ws, dialed, frames }
}

type Round = ReturnType<typeof armedRound>
const planes: readonly (readonly [string, (r: Round) => string])[] = [
  ['a fill', r => r.custody.resolveText(r.handle, CROSS_SITE)],
  ['a url query', r => r.custody.resolveUrl(`${ORIGIN}/set?p=${r.handle}`, CROSS_SITE)],
  ['a url fragment', r => r.custody.resolveUrl(`${ORIGIN}/set#${r.handle}`, CROSS_SITE)],
]

describe('the new password of a configured persona never leaves for the live target', () => {
  it('a page kept live by a second approved origin takes it on no plane', async () => {
    const r = armedRound([ORIGIN, PARTNER])
    assert.equal((await scriptPageDialOf(r.core, r.state)).kind, 'canonical')
    for (const [plane, release] of planes)
      assert.throws(() => release(r), /fork_unavailable/, plane)
    assert.equal(r.custody.resolveText('plain text', CROSS_SITE), 'plain text')
  })

  it('a page not opened yet takes it on no plane, since it may still open live', () => {
    const r = armedRound([ORIGIN, PARTNER])
    for (const [plane, release] of planes)
      assert.throws(() => release(r), /fork_unavailable/, plane)
  })

  it('a page on the round’s fork takes it on every plane', async () => {
    const r = armedRound()
    assert.equal((await scriptPageDialOf(r.core, r.state)).kind, 'fork')
    for (const [plane, release] of planes) {
      const sent = release(r)
      assert.ok(!sent.includes(r.handle), plane)
      assert.ok(sent.includes(r.password) || sent.includes(encodeURIComponent(r.password)), plane)
    }
  })

  it('a kovo.ws frame is refused before a live socket opens, and rides a fork’s', async () => {
    const live = armedRound([ORIGIN, PARTNER])
    await scriptPageDialOf(live.core, live.state)
    await assert.rejects(live.ws(ORIGIN, live.handle), /fork_unavailable/)
    assert.deepEqual(live.dialed, [])

    const forked = armedRound()
    await assert.rejects(forked.ws(ORIGIN, forked.handle), /the socket edge ends here/)
    assert.deepEqual(forked.dialed, ['fork'])
    assert.ok(forked.frames[0]?.includes(JSON.stringify(forked.password).slice(1, -1)))
  })
})
