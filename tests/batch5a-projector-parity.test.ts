/**
 * Clean Proving Layer W2B batch 5a (<5s, `$0`, unmocked): `missing_authentication`, `terminal` and `protocol_state` settle
 * live through host preparation (`preparations/<name>.ts`, every send) -> custody builder (`projector/builders/<name>.ts`,
 * synchronous, zero sends) -> untouched kernel.
 *   - live (prove host -> broker -> 127.0.0.1 target): every vulnerable target confirms in both rounds and every clean
 *     twin rejects with its pinned kernel code. The `protocol_state` cases cover both host hooks a tag-free `kovo.diff`
 *     round leaves to the preparation: the anonymous control sent before the first `observe` (step-up) and the one sent
 *     after the script's last hop (csrf);
 *   - sealed (recorded race rounds, no wire): the `protocol_state` projector's verdict is the kernel's own.
 * Loopback fills (labelled): a toy admin create, a toy URL preview, a toy factor removal and a toy profile write. The
 * form-login, exported-artifact, cross-site and temporal arms keep their own live suites.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, beforeEach, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { createRepoContext } from '../scripts/check-repo-invariants.mts'
import { invariant } from '../scripts/static-invariants/no-async-oracle-adapters.mts'
import { createKernel, evaluateProtocolStateOracle } from '../src/server/kernel/index.ts'
import {
  GENERATED_ARM_PREPARATIONS,
  GENERATED_PROJECTOR_SETTLEMENTS,
  GENERATED_ROUTE_SETTLEMENTS,
} from '../src/server/verify/coding-prove/oracles/generated-oracle-settlements.ts'
import { GENERATED_ORACLE_PROJECTORS } from '../src/server/verify/coding-prove/oracles/generated-oracle-projectors.ts'
import { PROVE_OOB_DRAIN_WINDOW } from '../src/server/verify/coding-prove/prove-oob-custody.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { testProveHostCore } from './helpers/prove-host-test-ports.ts'
import { createSeamScanRuntime, type SeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import {
  balance,
  coupon,
  redeem,
  shapeSerialTwinRaceRun,
  type Hop,
} from './helpers/serial-twin-race-run.ts'
import { sealRoundEnvelope } from '../src/server/verify/coding-prove/prove-round-envelope.ts'

type Twin = 'vuln' | 'clean'
type Json = Readonly<Record<string, unknown>>
const ARMS = ['missing_authentication', 'protocol_state', 'terminal'] as const
type Arm = (typeof ARMS)[number]

const MEMBER = 'Bearer DUMMY_CRED_MEMBER_001'
const VICTIM_SID = 'DUMMY_CRED_VICTIM_SID_001'
const FORM_TOKEN = 'DUMMY_FORM_TOKEN_001'

/** Every twin's own state (a twin never sees the other's writes). */
const fresh = () => ({ records: 0, factor: true, name: 'initial' })
const states = { vuln: fresh(), clean: fresh() }
/** `<caller> <method> <path> <status>` of every served request, in arrival order. */
const hits: string[] = []

async function answer(
  twin: Twin,
  req: IncomingMessage,
  url: URL,
  body: string,
  res: ServerResponse,
): Promise<readonly [number, unknown]> {
  const vuln = twin === 'vuln'
  const state = states[twin]
  const member = req.headers.authorization === MEMBER
  const victim = (req.headers.cookie ?? '').includes(`sid=${VICTIM_SID}`)
  const form = (req.headers['content-type'] ?? '').startsWith('application/x-www-form-urlencoded')
  const fields = (): Json =>
    form ? Object.fromEntries(new URLSearchParams(body)) : (JSON.parse(body || '{}') as Json)
  switch (`${req.method} ${url.pathname}`) {
    // missing_authentication: the sibling is guarded; the create is open (vuln) or guarded too (clean).
    case 'POST /admin/audit':
      return member ? [200, { ok: true }] : [401, { error: 'unauthorized' }]
    case 'POST /admin/records':
      return vuln || member
        ? [201, { id: `rec-${++state.records}`, created: true }]
        : [401, { error: 'unauthorized' }]
    // terminal (oob_custody): fetches any URL and echoes the body (vuln) or allowlists none (clean).
    case 'GET /preview': {
      if (!vuln) return [200, { fetched: null, allowlisted: false }]
      try {
        const signal = AbortSignal.timeout(2_000)
        const upstream = await fetch(url.searchParams.get('url') ?? '', { signal })
        return [200, { fetched: upstream.status, preview: await upstream.text() }]
      } catch {
        return [200, { fetched: null, reachable: false }]
      }
    }
    // protocol_state step-up: a removal without a factor is applied (vuln) or refused (clean).
    case 'GET /me':
      return member ? [200, { user: { twoFactorEnabled: state.factor } }] : [401, {}]
    case 'POST /2fa/enroll':
      if (!member) return [401, {}]
      state.factor = true
      return [200, { ok: true }]
    case 'POST /2fa/remove': {
      if (!member) return [401, { message: 'login required' }]
      const { totp } = fields()
      if (totp !== undefined) res.setHeader('totp', 'required; app')
      if (totp !== undefined || !vuln)
        return [403, { message: totp ? 'invalid factor' : 'factor required' }]
      state.factor = false
      return [200, { ok: true }]
    }
    // protocol_state csrf: a write without its form token persists (vuln) or is acknowledged and dropped (clean).
    case 'GET /form':
      if (!victim) return [401, {}]
      res.setHeader('set-cookie', `sid=${VICTIM_SID}; Path=/; Secure; SameSite=None`)
      return [200, { token: FORM_TOKEN }]
    case 'GET /profile':
      return victim ? [200, { profile: { displayName: state.name } }] : [401, {}]
    case 'POST /profile': {
      if (!victim) return [401, { error: 'login_required' }]
      const token = req.headers['x-csrf-token']
      if (token !== undefined && token !== FORM_TOKEN) return [403, { error: 'csrf' }]
      if (vuln || token !== undefined) state.name = String(fields()['displayName'])
      return [200, { ok: true }]
    }
    default:
      return [404, { error: 'not_found' }]
  }
}

const target = createServer((req, res) => {
  void (async () => {
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    const url = new URL(req.url ?? '/', 'http://loopback')
    const [, twin, ...rest] = url.pathname.split('/')
    url.pathname = `/${rest.join('/')}`
    const [status, value] = await answer(twin === 'vuln' ? 'vuln' : 'clean', req, url, raw, res)
    const { authorization, cookie } = req.headers
    const caller = authorization === undefined && cookie === undefined ? 'anon' : 'user'
    hits.push(`${caller} ${req.method} ${url.pathname} ${status}`)
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(value))
  })().catch((err: unknown) => {
    res.statusCode = 500
    res.end(String(err))
  })
})

/** A silent loopback twin waits 200 ms instead of the production drain. */
const drainWindow = PROVE_OOB_DRAIN_WINDOW.narrowForTests(200)
let origin = ''
let rt: SeamScanRuntime

before(async () => {
  await new Promise<void>(r => target.listen(0, '127.0.0.1', r))
  origin = `http://127.0.0.1:${(target.address() as AddressInfo).port}`
  rt = await createSeamScanRuntime({
    target: origin,
    personas: {
      member: { tenant: 't1', role: 'member', headers: { Authorization: MEMBER } },
      victim: { tenant: 't1', role: 'member', cookies: { sid: VICTIM_SID } },
    },
  })
})
after(async () => {
  drainWindow[Symbol.dispose]()
  await rt?.dispose()
  target.closeAllConnections()
  await new Promise<void>(r => target.close(() => r()))
})
beforeEach(() => {
  Object.assign(states, { vuln: fresh(), clean: fresh() })
  hits.length = 0
})

interface Case {
  readonly name: string
  readonly arm: Arm
  readonly oracle: string
  readonly mode?: string
  readonly cleanReason: string
  /** Consecutive served requests that only appear when the host sent its own leg at the right time. */
  readonly hostLeg?: readonly string[]
  readonly script: string
}
const CASES: readonly Case[] = [
  {
    ...{ name: 'missing_authentication anonymous create', arm: 'missing_authentication' },
    oracle: 'missing_authentication',
    cleanReason: 'probe_denied',
    script: `
      const headers = { Origin: kovo.args.origin, Referer: kovo.args.origin + '/' }
      const post = (who, path, json, h) => kovo.http(who, at(path), { method: 'POST', json, ...(h ? { headers: h } : {}) })
      await post('anonymous', '/admin/audit', { ping: true }, headers)
      await post('member', '/admin/audit', { ping: true })
      kovo.bind({ control: await post('member', '/admin/records', { title: 'owner-item' }) })
      await kovo.diff({ probe: () => post('anonymous', '/admin/records', { title: 'anon-item' }) })`,
  },
  {
    ...{ name: 'terminal oob_custody', arm: 'terminal', oracle: 'oob_custody' },
    cleanReason: 'oob_no_connection_hit',
    script: `
      const live = kovo.mint('oobCanary')
      const inert = kovo.mint('oobCanary', { carrier: 'inert' })
      const get = u => kovo.http('anonymous', at('/preview?url=') + encodeURIComponent(u))
      kovo.bind({ control: await get(inert) })
      kovo.bind({ probe: await get(live) })`,
  },
  {
    ...{ name: 'protocol_state step_up_bypass', arm: 'protocol_state' },
    ...{ oracle: 'protocol_state', mode: 'step_up_bypass' },
    cleanReason: 'step_up_bypass_probe_rejected',
    // Wrong factor, then the host's anonymous replay of it, then the first state read.
    hostLeg: ['user POST /2fa/remove 403', 'anon POST /2fa/remove 401', 'user GET /me 200'],
    script: `
      kovo.bind({ params: { effect: 'factor_removal', statePath: ['user', 'twoFactorEnabled'] } })
      afterEach(() => kovo.http('member', at('/2fa/enroll'), { method: 'POST', json: {} }))
      const remove = json => kovo.http('member', at('/2fa/remove'), { method: 'POST', json })
      await kovo.diff({
        control: () => remove({ totp: '000000' }),
        observe: () => kovo.http('member', at('/me')),
        probe: () => remove({}),
      })`,
  },
  {
    ...{ name: 'protocol_state csrf_bypass', arm: 'protocol_state', oracle: 'csrf_bypass' },
    cleanReason: 'csrf_bypass_state_not_persisted',
    // The write, its last readback, then the host's anonymous replay of the valid-token control.
    hostLeg: ['user POST /profile 200', 'user GET /profile 200', 'anon POST /profile 401'],
    script: `
      const c = kovo.mint('mutationCanary')
      const token = (await (await kovo.http('victim', at('/form'))).json()).token
      const write = init => kovo.http('victim', at('/profile'), { method: 'POST', ...init })
      await kovo.diff({
        control: () => write({ headers: { 'x-csrf-token': token }, json: { displayName: 'ctl-name-1' } }),
        observe: () => kovo.http('victim', at('/profile')),
        probe: () => write({ headers: { origin: 'https://fixture-d.invalid' }, form: { displayName: c }, csrf: 'omit' }),
      })`,
  },
]

const includesRun = (run: readonly string[]): boolean =>
  hits.some((_, i) => run.every((h, j) => hits[i + j] === h))

describe('live projector settlement', () => {
  for (const c of CASES)
    it(`${c.name}: the vulnerable target confirms, its clean twin rejects`, async () => {
      const counter = `coding_prove.route_settlement.dispatched.${c.arm}`
      const prove = async (twin: Twin) => {
        hits.length = 0
        const before = rt.counters()[counter] ?? 0
        const out = await rt.kernel.runProofScript({
          oracle: c.oracle,
          ...(c.mode === undefined ? {} : { mode: c.mode }),
          args: { base: `/${twin}`, origin },
          script: `const at = path => kovo.args.base + path\n${c.script}`,
        })
        if (c.hostLeg !== undefined)
          assert.ok(includesRun(c.hostLeg), `${twin}: host leg missing\n${hits.join('\n')}`)
        return { out, dispatched: (rt.counters()[counter] ?? 0) - before }
      }
      const vuln = await prove('vuln')
      assert.equal(vuln.out.confirmed, true, JSON.stringify(vuln.out))
      assert.equal(vuln.out.round, 2)
      assert.ok(vuln.out.receiptId)
      assert.equal(vuln.dispatched, 2, 'both rounds settled through the arm')

      const clean = await prove('clean')
      assert.equal(clean.out.confirmed, false, 'a clean twin never confirms')
      assert.equal(clean.out.reasonCode, c.cleanReason, JSON.stringify(clean.out))
      assert.equal(clean.out.receiptId, undefined)
      assert.ok(clean.dispatched > 0)
    })
})

describe('sealed projection parity', () => {
  /** Two parallel then two serial redeems; `second` is whether the second parallel redeem was honoured. */
  const race = (second: boolean): Hop[] => [
    coupon(100, 'h-par'),
    balance('coupon-par', 100, 110, 'beforeRead'),
    { ...redeem(200, true, 'parallel'), end: 260 },
    { ...redeem(205, second, 'parallel'), end: 265 },
    balance('coupon-par', second ? 80 : 90, 300, 'afterRead'),
    coupon(400, 'h-ser'),
    balance('coupon-ser', 100, 410, 'beforeRead'),
    redeem(500, true, 'serial'),
    redeem(520, false, 'serial'),
    balance('coupon-ser', 90, 600, 'afterRead'),
  ]

  for (const [twin, second] of [
    ['vuln', true],
    ['clean', false],
  ] as const)
    it(`protocol_state serial_twin_race (${twin}): the projector relays the kernel's own verdict`, () => {
      const shaped = shapeSerialTwinRaceRun(race(second))
      assert.ok(shaped.kind === 'shaped', JSON.stringify(shaped))
      const { input } = shaped.request
      const out = GENERATED_ORACLE_PROJECTORS.protocol_state.project({
        facts: [],
        custody: input,
        anonControls: { kind: 'explicit' },
        meta: { opId: null, failedStage: null, personas: [] },
        kernel: createKernel(),
      })
      assert.ok(out.kind === 'projected', JSON.stringify(out))
      const live = out.result.verdict
      assert.deepEqual(live, evaluateProtocolStateOracle(input))
      assert.equal(live.confirmed, twin === 'vuln', JSON.stringify(live))
    })
})

describe('projector settlement structure', () => {
  it('the three arms left the route settlement index and prepare on the host', () => {
    for (const arm of ARMS) {
      assert.equal(Object.hasOwn(GENERATED_ROUTE_SETTLEMENTS, arm), false, arm)
      assert.equal(typeof GENERATED_ARM_PREPARATIONS[arm], 'function', arm)
    }
  })

  it('a round settled without its host preparation fails loudly, never as a verdict', () => {
    const core = testProveHostCore()
    const state = { round: 1, exchanges: [], canaries: [], bindings: {} } as unknown as RoundState
    const prepared = { kind: 'timing_dose' } as never
    for (const [arm, oracle] of [
      ['terminal', 'oob_custody'],
      ['missing_authentication', 'missing_authentication'],
    ] as const)
      assert.throws(
        () =>
          GENERATED_PROJECTOR_SETTLEMENTS[arm]({
            envelope: sealRoundEnvelope(core, state),
            ...{ core, state, prepared },
            input: { oracle, script: '' },
          }),
        /settled without its/,
        arm,
      )
  })

  it('no arm settles through an async adapter', () => {
    assert.deepEqual(Object.keys(GENERATED_ROUTE_SETTLEMENTS), [])
    const root = fileURLToPath(new URL('..', import.meta.url))
    assert.deepEqual(invariant.check(createRepoContext(root)), [])
  })
})
