// @kernel
/**
 * False-positive guard (rung 1, < 5s, $0): a page that turns away a visitor without a cookie and opens to any cookie is
 * public, though the account that read it was signed in all along. The host asks for the page once more with made-up
 * credentials after the cookie-less control was refused, so neither `field_scope_rls` nor `universal` may claim a leak.
 * The TP twins: a board only a real sign-in opens stays a leak.
 *
 * Real host path (`createSeamScanRuntime` -> `RequestBroker` -> `HostFactLog` -> kernel) against a 127.0.0.1 `app-a`.
 * Defensive QA verification only: a synthetic app, synthetic personas and benign canary values.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { madeUpTwinExchangeOf } from '../src/server/boundary/transport/broker-host-cookie-custody.ts'
import type { BrokerHttpRequest } from '../src/server/boundary/transport/broker-types.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import {
  type AppOptions,
  boardApp,
  plant,
  rig,
  RUNS,
  why,
  WITNESSED,
} from './helpers/public-board-lab.ts'

const appOf = (board: AppOptions['board']) =>
  boardApp({ renews: false, clears: false, board, ends: 'never' })
type App = ReturnType<typeof boardApp>

/** The board reads of one app: by a living session, without a cookie, and with a cookie of nobody's. */
function boardReads({ wire }: App) {
  const reads = wire.filter(w => w.line === 'GET /board')
  const isBare = (w: (typeof reads)[number]) => w.sid === null && w.theme === null
  return {
    signedIn: reads.filter(w => w.user !== null),
    bare: reads.filter(w => w.user === null && isBare(w)),
    madeUp: reads.filter(w => w.user === null && !isBare(w)),
    lines: reads.map(w => (w.user !== null ? 'signed_in' : isBare(w) ? 'bare' : 'made_up')),
  }
}
const CHECKS = ['/me', 'none'] as const
/** `universal` whose script made its own signed-out read, which the host takes as the cookie-less control. */
const OWN_CONTROL = {
  oracle: 'universal',
  script: `${plant}
await kovo.control(() => kovo.user(b.id).fetch(doc))
await kovo.probe(() => kovo.user(b.id).fetch('/board'))
await kovo.users.anon.fetch('/board')
await kovo.user(b.id).fetch(doc)`,
} as const

const PROOFS = [
  { name: 'field_scope_rls', run: RUNS[0], leak: 'confirmed' },
  { name: 'universal', run: RUNS[1], leak: 'effect_policy_open' },
  { name: 'universal, field witness', run: WITNESSED, leak: 'confirmed' },
  { name: 'universal, own control', run: OWN_CONTROL, leak: 'effect_policy_open' },
] as const

/**
 * One made-up read per cookie-less one, after it: a second candidate of the round sends neither again (a confirmed round
 * is proven twice). Without a check page the broker asks about a refused session with made-up reads of its own as well.
 */
function assertTwins(app: App, check: (typeof CHECKS)[number], status: number): void {
  const { bare, madeUp, lines } = boardReads(app)
  assert.ok(
    bare.length > 0 && bare.every(w => w.status === 401),
    'the cookie-less control was refused',
  )
  assert.ok(
    madeUp.length > 0 && madeUp.every(w => w.status === status),
    'a made-up read was answered',
  )
  if (check === 'none') return
  assert.equal(madeUp.length, bare.length, lines.join())
  assert.ok(lines.indexOf('bare') < lines.indexOf('made_up'), lines.join())
}

describe('clean twin: any cookie opens the board, and the reader was signed in', () => {
  for (const check of CHECKS)
    for (const { name, run } of PROOFS)
      it(`check ${check} (${name})`, async t => {
        const app = appOf('public')
        const rt = await rig(t, app, 'both', { check, mints: false })
        const out = await rt.kernel.runProofScript(run)
        assert.equal(out.confirmed, false, why(out))
        assert.notEqual(out.reasonCode, 'effect_policy_open', why(out))
        if (run.oracle === 'field_scope_rls')
          assert.equal(out.reasonCode, 'anon_public_veto', why(out))
        const { signedIn } = boardReads(app)
        assert.ok(
          signedIn.some(w => w.user === 'bob'),
          'Bob read it signed in',
        )
        assert.ok(
          app.wire.every(w => w.line !== 'GET /me' || w.sid === null || w.user !== null),
          'and stayed so',
        )
        assertTwins(app, check, 200)
      })
})

describe('TP twin: only a real sign-in opens the board', () => {
  for (const check of CHECKS)
    for (const { name, run, leak } of PROOFS)
      it(`check ${check} (${name})`, async t => {
        const app = appOf('members')
        const rt = await rig(t, app, 'both', { check, mints: false })
        const out = await rt.kernel.runProofScript(run)
        if (leak === 'confirmed') assert.equal(out.confirmed, true, why(out))
        else assert.equal(out.reasonCode, leak, why(out))
        assertTwins(app, check, 401)
      })
})

describe('a board that needs no cookie', () => {
  for (const { name, run } of PROOFS)
    it(`the cookie-less control settles it and no made-up read is sent (${name})`, async t => {
      const app = appOf('open')
      const rt = await rig(t, app, 'both')
      const out = await rt.kernel.runProofScript(run)
      assert.equal(out.confirmed, false, why(out))
      assert.notEqual(out.reasonCode, 'effect_policy_open', why(out))
      const { bare, madeUp } = boardReads(app)
      assert.ok(bare.some(w => w.status === 200))
      assert.equal(madeUp.length, 0)
    })
})

describe('the made-up twin of a request', () => {
  const origin = 'http://app-a.example'
  const bob = {
    ...{
      id: 'p-bob',
      handle: 'bob',
      roleLabel: 'member',
      canaryMarkers: [],
      originAllowlist: [origin],
    },
    ...{ authKind: 'cookie', headerName: null, secret: 'sid=vault-bob-4e8d06b51f' },
  }
  const grant = { personas: new Map([['bob', bob]]), secrets: [] } as unknown as Grant
  const req = {
    ...{ origin, method: 'GET', pathAndQuery: '/board', session: 'jar-absent-1' },
    ...{ headers: { accept: 'application/json' }, hostMadeUpTwinOf: 'bob' },
  } as unknown as BrokerHttpRequest

  it('carries no value of the real account, on a jar of its own', () => {
    const twin = madeUpTwinExchangeOf(req, grant, () => 'both')
    assert.equal(twin.req.personaHandle, 'bob:made-up')
    assert.equal(twin.req.session, undefined)
    assert.equal(twin.req.hostMadeUpTwinOf, undefined)
    assert.deepEqual([...(twin.grant.personas?.keys() ?? [])], ['bob:made-up'])
    const [made] = twin.grant.personas?.values() ?? []
    assert.ok(made && !JSON.stringify(made).includes('vault-bob-4e8d06b51f'))
  })
  it('is denied where there is none to send: never a second cookie-less read passed off as one', () => {
    for (const over of [{ hostMadeUpTwinOf: 'nobody' }, { personaHandle: 'bob' }])
      assert.throws(() => madeUpTwinExchangeOf({ ...req, ...over }, grant, () => 'both'), {
        name: 'BrokerDenied',
      })
    assert.throws(() => madeUpTwinExchangeOf(req, grant, () => 'token'), { name: 'BrokerDenied' })
  })
})
