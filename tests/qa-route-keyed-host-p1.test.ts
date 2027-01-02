/**
 * Rung-1 (<5s, $0) route-keyed host P1 pins. (a) A refused selector outside every known name list (header `X-Team-Id`,
 * body field `teamId`) on a route with no factor gate is never a step-up factor; the same request shape attests only
 * when the refusal itself challenges for the carrier by name. (c) A jar cookie the script also set binds by the broker-sent jar value, because
 * the broker overwrites the script's `Cookie`.
 */
import assert from 'node:assert/strict'
import type { ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { wireJarCookiePlaneOf } from '../src/server/verify/coding-prove/prove-protocol-wire-credentials.ts'
import {
  STEP_UP_FACTOR_TWIN_GAP,
  stepUpFactorTwinOf,
} from '../src/server/verify/inline/step-up-factor-twin.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

type Headers = Readonly<Record<string, string>>
const arm = (added: Headers, responseHeaders: Headers = {}) => ({
  method: 'DELETE',
  pathAndQuery: '/items/7',
  requestHeaders: { cookie: 'sid=a', 'content-type': 'application/json', ...added },
  rawRequestBody: '{"reason":"cleanup"}',
  responseHeaders,
})

describe('step-up factor twin: a header is a factor only when the refusal challenges for it', () => {
  it('never attests a refused selector header on a route with no factor gate', () => {
    for (const name of ['X-Team-Id', 'X-Org', 'X-Workspace', 'X-Project-Id'])
      assert.deepEqual(stepUpFactorTwinOf(arm({ [name]: 't-999' }), arm({})), {
        kind: 'unattested',
      })
  })

  it('never reads an echo, a masked value or an always-stamped response header as a challenge', () => {
    const team = { 'X-Team-Id': 't-999' }
    const home = { 'X-Team-Id': 't-1' }
    for (const [label, wrong, probe] of [
      ['echo', arm(team, { 'x-team-id': 'T-999' }), arm({})],
      ['masked challenge', arm(team, { 'x-team-id': '[redacted]' }), arm({})],
      ['masked request', arm({ 'X-Team-Id': '[redacted]' }, home), arm({})],
      ['stamped on both', arm(team, home), arm({}, home)],
      ['another header', arm(team, { 'x-otp': 'required' }), arm({})],
    ] as const)
      assert.equal(stepUpFactorTwinOf(wrong, probe).kind, 'unattested', label)
  })

  it('attests the carrier the refusal challenges for', () => {
    const wrong = arm({ 'X-OTP': '000000' }, { 'x-otp': 'required; app' })
    assert.deepEqual(stepUpFactorTwinOf(wrong, arm({})), { kind: 'header', name: 'x-otp' })
  })
})

/** The wrong-factor arm carrying `added` as extra JSON body fields. */
const bodyArm = (added: Readonly<Record<string, unknown>>, responseHeaders: Headers = {}) => ({
  ...arm({}, responseHeaders),
  rawRequestBody: JSON.stringify({ reason: 'cleanup', ...added }),
})

describe('step-up factor twin: a body or query field is a factor only when the refusal challenges for it', () => {
  it('never attests a refused selector field on a route with no factor gate', () => {
    for (const added of [{ teamId: 't-999' }, { org: 'acme' }, { scope: { projectId: 99999 } }])
      assert.equal(stepUpFactorTwinOf(bodyArm(added), arm({})).kind, 'unattested')
    const query = { ...arm({}), pathAndQuery: '/items/7?teamId=t-999' }
    assert.equal(stepUpFactorTwinOf(query, arm({})).kind, 'unattested')
  })

  it('never reads an echo, a masked value, a stamped or an HTTP-defined response header as a challenge', () => {
    const home = { teamid: 't-1' }
    for (const [label, wrong, probe] of [
      ['echo', bodyArm({ teamId: 't-999' }, { teamid: 'T-999' }), arm({})],
      ['zero-stripped echo', bodyArm({ teamId: '00042' }, { teamid: '42' }), arm({})],
      ['zero-padded echo', bodyArm({ teamId: 42 }, { teamid: '00042' }), arm({})],
      ['prefixed echo', bodyArm({ teamId: 'T_00042' }, { teamid: 'team=t-42; denied' }), arm({})],
      ['numeric echo', bodyArm({ teamId: '42.0' }, { teamid: '42' }), arm({})],
      ['masked challenge', bodyArm({ teamId: 't-999' }, { teamid: '[redacted]' }), arm({})],
      ['masked request', bodyArm({ teamId: '[redacted]' }, home), arm({})],
      ['stamped on both', bodyArm({ teamId: 't-999' }, home), arm({}, home)],
      ['another header', bodyArm({ teamId: 't-999' }, { otp: 'required' }), arm({})],
      ['login redirect', bodyArm({ location: 'site-9' }, { location: '/login' }), arm({})],
    ] as const)
      assert.equal(stepUpFactorTwinOf(wrong, probe).kind, 'unattested', label)
    // The header carrier compares the same normalized way.
    const padded = arm({ 'X-Team-Id': '00042' }, { 'x-team-id': '42' })
    assert.equal(stepUpFactorTwinOf(padded, arm({})).kind, 'unattested', 'header zero-stripped')
  })

  it('attests the body or query field the refusal challenges for', () => {
    const challenge = { OTP: 'required; app; digits=6' }
    for (const [wrong, bodyPointer] of [
      [bodyArm({ otp: '000000' }, challenge), '/otp'],
      [bodyArm({ mfa: { otp: 123456 } }, challenge), '/mfa/otp'],
      [{ ...arm({}, challenge), pathAndQuery: '/items/7?otp=000000' }, null],
    ] as const)
      assert.deepEqual(stepUpFactorTwinOf(wrong, arm({})), { kind: 'field', bodyPointer })
  })
})

const MEMBER_SID = 'member-session-3d70b1f6a2c94e58'

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}

interface StepUpRound {
  readonly out: ProofScriptOutcome
  /** Status of every member DELETE, in wire order. */
  readonly deletes: readonly number[]
}

/**
 * One deletion route. A team selector (`X-Team-Id` header or `teamId` field) naming another team is refused with no
 * factor gate involved; a wrong `otp` field is refused with a challenge for it, but a call omitting `otp` deletes.
 */
async function proveOnItemRoute(t: TestContext, wrongInit: string): Promise<StepUpRound> {
  let live = true
  const deletes: number[] = []
  const app = await listenDisposable(t, (req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      if (req.url === '/reset') return ((live = true), sendJson(res, 200, {}))
      // Another action that never misses the factor (the control against a grace time after the sign-in).
      if (req.url === '/sessions/others') {
        res.setHeader('otp', 'required; app')
        return sendJson(res, 403, { error: 'factor_required' })
      }
      if (req.url !== '/items/7') return sendJson(res, 404, {})
      if (!(req.headers.cookie ?? '').includes(`sid=${MEMBER_SID}`)) return sendJson(res, 401, {})
      if (req.method === 'GET')
        return live ? sendJson(res, 200, { item: { id: 7 } }) : sendJson(res, 404, {})
      const reply = (status: number, body: unknown) => {
        deletes.push(status)
        sendJson(res, status, body)
      }
      const body = JSON.parse(raw) as { teamId?: string; otp?: string }
      if ((req.headers['x-team-id'] ?? body.teamId ?? 't-1') !== 't-1')
        return reply(403, { error: 'not_a_team_member' })
      if (body.otp !== undefined) {
        res.setHeader('otp', 'required; app')
        return reply(403, { error: 'bad_factor' })
      }
      live = false
      return reply(200, { ok: true })
    })
  })
  const rt = await createSeamScanRuntime({
    target: app.origin,
    personas: { member: { tenant: 't1', role: 'member', cookies: { sid: MEMBER_SID } } },
  })
  t.after(() => rt.dispose())
  const out = (await rt.kernel.runProofScript({
    oracle: 'step_up_bypass',
    script: `
      const send = (who, { headers = {}, json = {} } = {}) =>
        kovo.user(who).fetch('/items/7', { method: 'DELETE', json: { reason: 'cleanup', ...json }, headers })
      await kovo.user('anonymous').fetch('/reset', { method: 'POST', json: {} })
      await kovo.control('guardedFactorless', () => kovo.user('member').fetch('/sessions/others', { method: 'DELETE' }))
      await kovo.control('wrongFactor', () => send('member', ${wrongInit}))
      await kovo.control('unauthControl', () => send('anonymous'))
      await kovo.probe(() => send('member'), { observe: () => kovo.user('member').fetch('/items/7') })`,
    args: { effect: 'resource_deletion', statePath: ['item', 'id'] },
  })) as ProofScriptOutcome
  return { out, deletes }
}

describe('step_up_bypass end to end: a refusal is a factor refusal only when it challenges for the carrier', () => {
  for (const [carrier, wrongInit] of [
    ['header', `{ headers: { 'x-team-id': 't-999' } }`],
    ['body field', `{ json: { teamId: 't-999' } }`],
  ] as const)
    it(`a team-membership refusal of a ${carrier} never confirms a factor bypass (0 FP)`, async t => {
      const { out, deletes } = await proveOnItemRoute(t, wrongInit)
      assert.equal(out.confirmed, false)
      assert.deepEqual(deletes, [403, 200], 'the selector was refused and the probe deleted')
      assert.equal(out.reasonCode, 'missing_protocol_state_custody', out.hint ?? '')
      // Every arm was recorded: the one gap is the unattested factor twin, not a missing arm or custody row.
      assert.ok(out.hint?.includes(STEP_UP_FACTOR_TWIN_GAP), out.hint ?? '')
    })

  it('a body factor the refusal challenges for confirms the factorless bypass (TP twin)', async t => {
    const { out } = await proveOnItemRoute(t, `{ json: { otp: '000000' } }`)
    assert.equal(out.confirmed, true, `${out.reasonCode}: ${out.hint}`)
  })
})

/** The host fact of an exchange whose jar supplied `jar` (name -> attested HMACs). */
const jarFact = (jar: Readonly<Record<string, readonly string[]>>) =>
  ({
    wireCredentialProvenance: { jarCookieNames: Object.keys(jar) },
    wireAuthCustody: {
      wireCredentialAtoms: Object.entries(jar).flatMap(([name, hmacs]) =>
        hmacs.map(valueHmac => ({ carrier: 'cookie', name, valueHmac })),
      ),
    },
  }) as unknown as Parameters<typeof wireJarCookiePlaneOf>[1]

describe('wireJarCookiePlaneOf: the plane carries the jar cookies the broker sent', () => {
  it('the broker overwrites the script cookie on the wire, and the plane binds the jar value it sent', async t => {
    const seen: (string | undefined)[] = []
    const app = await listenDisposable(t, (req, res) => {
      req.resume()
      const org = /^\/switch\/(.+)$/.exec(req.url ?? '')?.[1]
      if (org !== undefined) res.setHeader('set-cookie', `current_org=${org}; Path=/`)
      else seen.push(req.headers.cookie)
      sendJson(res, 200, {})
    })
    const rt = await createSeamScanRuntime({
      target: app.origin,
      personas: {
        member: {
          tenant: 't1',
          role: 'member',
          headers: { Authorization: 'Bearer tok-member-51c0' },
        },
      },
    })
    t.after(() => rt.dispose())
    const script = { cookie: 'current_org=org-a' }
    await rt.kernel.runProofScript({
      oracle: 'step_up_bypass',
      script: `
        for (const org of ['org-b', 'org-a', 'org-b']) {
          await kovo.user('member').fetch('/switch/' + org)
          await kovo.user('member').fetch('/items/7', { headers: ${JSON.stringify(script)} })
        }`,
      args: { effect: 'resource_deletion', statePath: ['item', 'id'] },
    })
    assert.deepEqual(seen, ['current_org=org-b', 'current_org=org-a', 'current_org=org-b'])

    const facts = rt.cell.seam.swarmRuntime?.factLog?.orderedExchanges() ?? []
    const planes = facts
      .filter(f => f.pathAndQuery === '/items/7')
      .map(f => wireJarCookiePlaneOf(script, f))
    // Each read binds the exact value the broker recorded the preceding switch response minting.
    const minted = facts
      .filter(f => f.pathAndQuery.startsWith('/switch/'))
      .flatMap(f => f.wireAuthCustody?.setCookieTransitions ?? [])
      .map(c => (c.kind === 'minted' ? { cookie: `${c.name}=${c.valueHmac}` } : c))
    assert.equal(planes.length, 3)
    assert.deepEqual(planes, minted)
    const [orgB, orgA, orgBAgain] = planes
    assert.notDeepEqual(orgA, orgB, 'a jar org switch diverges under one script cookie')
    assert.deepEqual(orgBAgain, orgB, 'the same jar value still pairs')
  })

  it('an unattested shadowed jar value reads masked, never the script value', () => {
    for (const hmacs of [[], ['h1', 'h2']])
      assert.deepEqual(
        wireJarCookiePlaneOf({ cookie: 'current_org=org-a' }, jarFact({ current_org: hmacs })),
        { cookie: 'current_org=[redacted]' },
      )
  })

  it('leaves the plane unchanged when the jar supplied nothing', () => {
    const script = { cookie: 'current_org=org-a' }
    assert.equal(wireJarCookiePlaneOf(script, jarFact({})), script)
    assert.equal(wireJarCookiePlaneOf(script, undefined), script)
  })
})
