/**
 * Rung-1 (<5s, $0, loopback only): a sign-in sent from a jar that already held a cookie, or answered by a redirect or a
 * `GET`, through the production prove host.
 *
 *   TP     a jar whose session is still pending its second factor names another user on the sign-in, and the cookie that
 *          answer sets opens that user's data: the minted-credential reach settles, and no `missing_authentication`
 *          candidate claims the round;
 *   CLEAN  the target keeps the pending user, the jar signed in with the user's own vault password, no read was refused
 *          under the pending cookie, or a write lies in between: no reach.
 */
import assert from 'node:assert/strict'
import { after, before, describe, test, type TestContext } from 'node:test'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { mintedReachEffectOf } from '../src/server/verify/policy-corroboration/minted-reach-effect.ts'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import {
  readKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { WIRE_ONLY } from './helpers/review-offer.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const OWNER = 'owner-vault-session-7be1'
const NOTES = '/api/notes'
const SIGN_IN = '/session/sign_in'

interface App {
  /** The second step signs in the user it names, not the one whose first factor was checked. */
  readonly trustsNamedUser: boolean
  /** Every answer sets the session cookie again under a new value. */
  readonly rolls: boolean
}
const VULNERABLE: App = { trustsNamedUser: true, rolls: false }

/**
 * `sid` names a session: a visitor's, one pending its second factor, or a signed-in one. Only `owner` may read the notes.
 * The first step checks a password (`owner`'s is its vault secret), the second a one-time code.
 */
async function startApp(t: TestContext, { trustsNamedUser, rolls }: App): Promise<string> {
  const sessions = new Map<string, { user: string; pending: boolean }>()
  const notes: string[] = []
  let minted = 0
  const { origin } = await listenDisposable(t, (req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const url = new URL(req.url ?? '/', origin)
      const sid = /(?:^|; )sid=([^;]+)/.exec(String(req.headers.cookie ?? ''))?.[1] ?? ''
      const session = sessions.get(sid)
      const open = (user: string, pending: boolean): Record<string, string> => {
        const id = `s-${String(++minted).padStart(6, '0')}-${url.port}-9c4e7d21`
        sessions.set(id, { user, pending })
        return { 'set-cookie': `sid=${id}; Path=/; HttpOnly` }
      }
      const send = (status: number, body: unknown, headers: Record<string, string> = {}): void => {
        const rolled = rolls && session && !headers['set-cookie']
        const own = rolled ? open(session.user, session.pending) : headers
        res.writeHead(status, { 'content-type': 'application/json', ...headers, ...own })
        res.end(JSON.stringify(body))
      }
      const isOwner = req.headers.authorization === `Bearer ${OWNER}`
      if (url.pathname === '/api/settings') return send(200, { saved: true })
      if (url.pathname === '/welcome') return send(200, { hello: true }, open('visitor', true))
      if (url.pathname === '/api/me') {
        const user = isOwner ? 'owner' : session && !session.pending ? session.user : null
        return user === null
          ? send(401, { error: 'sign in first' })
          : send(200, { account: user, mfa: { enrolled: true } })
      }
      if (url.pathname === NOTES) {
        if (req.method === 'POST') {
          if (!isOwner) return send(401, { error: 'sign in first' })
          notes.push(String((JSON.parse(raw) as Record<string, unknown>)['note']))
          return send(201, { saved: true })
        }
        const isIn = isOwner || (session?.user === 'owner' && !session.pending)
        return isIn ? send(200, { notes }) : send(401, { error: 'sign in first' })
      }
      if (url.pathname === '/session/callback' && session) {
        const named = trustsNamedUser ? url.searchParams.get('user') : null
        return send(200, { ok: true }, open(named ?? session.user, false))
      }
      if (url.pathname !== SIGN_IN) return send(404, { error: 'not found' })
      const {
        user = '',
        password = '',
        code = '',
        otp = '',
      } = raw ? (JSON.parse(raw) as Record<string, string>) : {}
      if (otp !== '') return send(401, { error: 'invalid code' }, { otp: 'required' })
      const to = { location: '/home' }
      if (code !== '' && session)
        return send(302, {}, { ...to, ...open(trustsNamedUser ? user : session.user, false) })
      const isRight = user === 'owner' ? password === OWNER : password === 'mallory-own-pass'
      if (!isRight) return send(401, { error: 'wrong password' })
      return send(302, {}, { location: '/session/otp', ...open(user, true) })
    })
  })
  return origin
}

let host: SeamScanSharedHost
before(async () => {
  host = await createSeamScanSharedHost()
})
after(() => host.dispose())

const post = (json: string): string => `jar.fetch('${SIGN_IN}', { method: 'POST', json: ${json} })`
const PRE_READ = `await jar.fetch('${NOTES}')`
interface Script {
  readonly first?: string
  readonly early?: string
  readonly probe?: string
  readonly between?: string
}
const scriptOf = ({
  first = `await ${post("{ user: 'mallory', password: 'mallory-own-pass' }")}`,
  early = PRE_READ,
  probe = post("{ user: 'owner', code: '111111' }"),
  between = '',
}: Script): string => `
const { anon } = kovo.users
const owner = kovo.user('owner')
await owner.fetch('${NOTES}', { method: 'POST', json: { note: kovo.mint('victimCanary') } })
const jar = kovo.jar()
${first}
${early}
await kovo.probe(() => ${probe})
${between}
await jar.fetch('${NOTES}')`

async function runtimeOn(t: TestContext, app: App) {
  const target = await startApp(t, app)
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    {
      target,
      personas: {
        owner: {
          ...{ headers: { authorization: `Bearer ${OWNER}` }, principalIdentifier: 'owner' },
          ...{ tenant: 'org-a', role: 'member' },
        },
      },
    },
  )
  t.after(() => rt.dispose())
  return rt
}

/** The outcome of one universal proof, and the capsule sealed for its probe. */
async function sealed(t: TestContext, script: Script = {}, app: App = VULNERABLE) {
  const rt = await runtimeOn(t, app)
  const out = await rt.kernel.runProofScript({
    oracle: UNIVERSAL_PROVE_ORACLE,
    script: scriptOf(script),
  })
  assert.equal(out.confirmed, false, 'no Tier 1 verdict rests on this witness')
  const runId = rt.cell.run.id
  const reader = host.storage.createKisExchangeReader(runId)
  const snapshots = host.storage.listKernelInputSnapshots(runId).flatMap(row => {
    const read = readKernelInputSnapshot(row.snapshotJson, reader.read)
    return read.ok ? [read.snapshot] : []
  })
  reader.dispose()
  const snapshot = snapshots.at(-1)
  assert.ok(snapshot, `the round sealed its probe: ${JSON.stringify(out)}`)
  return { out, snapshot }
}

function probeOf(s: KernelInputSnapshotV1): KisFact {
  const probe = s.facts.find(f => f.exchangeId === s.claims.probe)
  assert.ok(probe)
  return probe
}
const effectOf = (s: KernelInputSnapshotV1) => mintedReachEffectOf(s, probeOf(s))
const lastReadOf = (s: KernelInputSnapshotV1): KisFact | undefined =>
  s.facts.findLast(f => f.method === 'GET' && f.path === NOTES)

function reached(s: KernelInputSnapshotV1): void {
  const effect = effectOf(s)
  assert.ok(effect, 'the cookie the sign-in set opened the read')
  assert.equal(effect.carrier, 'session_cookie')
  assert.equal(effect.control.kind, 'refused_before_issuance')
  assert.equal(s.facts.find(f => f.exchangeId === effect.control.exchangeId)?.status, 401)
  assert.deepEqual(effect.counterparty, { kind: 'planted_value_served', ownerPersona: 'owner' })
  const settled = thinWireEffectOf(s, WIRE_ONLY)
  assert.ok(settled.kind === 'live_effect', JSON.stringify(settled))
  assert.deepEqual(settled.effect, effect)
}

describe('a pending session names another user on the sign-in', () => {
  test('TP: the redirect that signs the jar in opens the other account', async t => {
    const { out, snapshot } = await sealed(t)
    assert.equal(probeOf(snapshot).status, 302)
    reached(snapshot)
    assert.ok(!JSON.stringify(out).includes('missing_authentication'), JSON.stringify(out))
  })

  test('TP: so does a GET callback, and a session whose cookie rolls on every answer', async t => {
    const callback = await sealed(t, { probe: "jar.fetch('/session/callback?user=owner')" })
    assert.equal(probeOf(callback.snapshot).method, 'GET')
    reached(callback.snapshot)
    reached((await sealed(t, {}, { ...VULNERABLE, rolls: true })).snapshot)
  })

  test('CLEAN: the target signs in the user whose first factor it checked', async t => {
    const { snapshot } = await sealed(t, {}, { ...VULNERABLE, trustsNamedUser: false })
    assert.equal(lastReadOf(snapshot)?.status, 401)
    assert.equal(effectOf(snapshot), null)
  })

  test('CLEAN: a jar that sent the vault password of the user on any hop is an ordinary sign-in', async t => {
    const vault = "{ user: 'owner', password: owner.secret('secret') }"
    const twoStep = await sealed(t, { first: `await ${post(vault)}` })
    assert.equal(lastReadOf(twoStep.snapshot)?.status, 200, 'the sign-in itself worked')
    assert.equal(effectOf(twoStep.snapshot), null, 'the first step sent it')
    // Only a jar with a standing leaves that candidate out: an ordinary sign-in keeps the rejection it had.
    assert.match(JSON.stringify(twoStep.out), /missing_authentication/)
    const inProbe = "{ user: 'owner', code: '111111', password: owner.secret('secret') }"
    const oneStep = await sealed(t, { probe: post(inProbe) })
    assert.equal(lastReadOf(oneStep.snapshot)?.status, 200)
    assert.equal(effectOf(oneStep.snapshot), null, 'the probe sent it')
  })

  test('CLEAN: no read refused under the pending cookie, or a write before the last read', async t => {
    const unread = await sealed(t, { early: `await anon.fetch('${NOTES}')` })
    assert.equal(effectOf(unread.snapshot), null, 'a refusal of a jar without the cookie')
    const between = "await anon.fetch('/api/settings', { method: 'POST', json: { open: true } })"
    assert.equal(effectOf((await sealed(t, { between })).snapshot), null, 'a write in between')
  })

  test('CLEAN: one recorded fact changed', async t => {
    const { snapshot: s } = await sealed(t)
    const wireOf = (f: KisFact) => {
      assert.ok(f.wireAuthCustody?.kind === 'projected')
      return f.wireAuthCustody.custody
    }
    // SYNTHETIC: each twin changes the sealed custody of one hop of the jar.
    const withWire = (f: KisFact, change: Partial<ReturnType<typeof wireOf>>) => ({
      ...s,
      facts: s.facts.map(x =>
        x === f
          ? {
              ...x,
              wireAuthCustody: {
                kind: 'projected' as const,
                custody: { ...wireOf(x), ...change },
              },
            }
          : x,
      ),
    })
    const first = s.facts.find(f => f.path === SIGN_IN)
    const denied = s.facts.find(f => f.method === 'GET' && f.path === NOTES)
    assert.ok(first && denied)
    const twins: Readonly<Record<string, KernelInputSnapshotV1>> = {
      'the refused read sent a vault secret': withWire(denied, { vaultSecretAbsent: false }),
      'the first step was never scanned': withWire(first, { vaultSecretAbsent: undefined }),
      'nothing recorded handed out the pending cookie': withWire(first, {
        setCookieTransitions: [],
      }),
      'the sign-in set no cookie': withWire(probeOf(s), { setCookieTransitions: [] }),
    }
    for (const [why, twin] of Object.entries(twins)) assert.equal(effectOf(twin), null, why)
  })
})

describe('a login-stage step-up of several requests', () => {
  const ME = '/api/me'
  /** `mid` runs on the jar between `beforeRead` and the probe. */
  const elevation = (first: string, mid: string): string => `
const owner = kovo.user('owner')
const login = (jar, json) => jar.fetch('${SIGN_IN}', { method: 'POST', json })
const right = { user: 'mallory', password: 'mallory-own-pass' }
await kovo.control('enrollmentWitness', () => owner.fetch('${ME}'))
const wrongJar = kovo.jar()
await kovo.control('wrongFactor', () => login(wrongJar, { ...right, otp: '000000' }))
await kovo.control('wrongFactorReadback', () => wrongJar.fetch('${ME}'))
await kovo.control('unauthControl', () => login(kovo.jar(), {}))
const jar = kovo.jar()
${first}
await kovo.control('beforeRead', () => jar.fetch('${ME}'))
${mid}
await kovo.probe(() => login(jar, right))
await kovo.control('afterRead', () => jar.fetch('${ME}'))`
  const ARGS = { effect: 'session_elevation', statePath: '/mfa/enrolled', identityPath: '/account' }
  const prove = async (t: TestContext, first: string, mid: string) => {
    const rt = await runtimeOn(t, VULNERABLE)
    const script = elevation(first, mid)
    const out = await rt.kernel.runProofScript({ oracle: 'step_up_bypass', args: ARGS, script })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    return { out, counters: rt.counters() }
  }
  const UNATTESTED = 'step_up_bypass_jar_transition_unattested'
  const standing = 'coding_prove.step_up.pre_probe_jar'

  test('every hop between the two reads joins the ceremony, and a refused pre-auth cookie is no session', async t => {
    const twoHops = await prove(t, '', "await jar.fetch('/welcome')")
    assert.notEqual(twoHops.out.reasonCode, UNATTESTED, JSON.stringify(twoHops.out))
    assert.ok((twoHops.counters[`${standing}.credential_free`] ?? 0) > 0)
    const preAuth = await prove(t, "await jar.fetch('/welcome')", '')
    assert.notEqual(preAuth.out.reasonCode, UNATTESTED, JSON.stringify(preAuth.out))
    assert.ok((preAuth.counters[`${standing}.unprivileged_pre_auth_jar`] ?? 0) > 0)
  })

  test('CLEAN: a vault password on another hop of the login is refused by name', async t => {
    const withPassword = "await login(jar, { user: 'owner', password: owner.secret('secret') })"
    const { out, counters } = await prove(t, '', withPassword)
    assert.equal(out.reasonCode, UNATTESTED, JSON.stringify(out))
    assert.match(out.hint ?? '', /pre_probe_jar_not_credential_free: a jar that held a cookie/)
    assert.deepEqual(
      Object.keys(counters).filter(name => name.startsWith(standing)),
      [],
    )
  })
})
