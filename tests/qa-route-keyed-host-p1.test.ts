/**
 * Rung-1 (<5s, $0) route-keyed host P1 pins. (a) A refused selector header outside every known name list (`X-Team-Id`)
 * on a route with no factor gate is never a step-up factor; the same request shape attests only when the refusal
 * itself challenges for the carrier. (c) A jar cookie the script also set binds by the broker-sent jar value, because
 * the broker overwrites the script's `Cookie`.
 */
import assert from 'node:assert/strict'
import type { ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { wireJarCookiePlaneOf } from '../src/server/verify/coding-prove/prove-protocol-wire-credentials.ts'
import { stepUpFactorTwinOf } from '../src/server/verify/inline/step-up-factor-twin.ts'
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

const MEMBER_SID = 'member-session-3d70b1f6a2c94e58'

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}

/** One deletion route with a team selector and no factor gate. */
async function proveOnTeamRoute(t: TestContext): Promise<ProofScriptOutcome> {
  let live = true
  const app = await listenDisposable(t, (req, res) => {
    req.resume()
    req.on('end', () => {
      if (req.url !== '/items/7') return sendJson(res, 404, {})
      if (!(req.headers.cookie ?? '').includes(`sid=${MEMBER_SID}`)) return sendJson(res, 401, {})
      if (req.method === 'GET')
        return live ? sendJson(res, 200, { item: { id: 7 } }) : sendJson(res, 404, {})
      if ((req.headers['x-team-id'] ?? 't-1') !== 't-1')
        return sendJson(res, 403, { error: 'not_a_team_member' })
      live = false
      return sendJson(res, 200, { ok: true })
    })
  })
  const rt = await createSeamScanRuntime({
    target: app.origin,
    personas: { member: { tenant: 't1', role: 'member', cookies: { sid: MEMBER_SID } } },
  })
  t.after(() => rt.dispose())
  return rt.kernel.runProofScript({
    oracle: 'step_up_bypass',
    script: `
      const send = (who, headers = {}) =>
        kovo.http(who, '/items/7', { method: 'DELETE', json: { reason: 'cleanup' }, headers })
      kovo.bind({ wrongFactor: await send('member', { 'x-team-id': 't-999' }) })
      kovo.bind({ unauthControl: await send('anonymous') })
      kovo.bind({ beforeRead: await kovo.http('member', '/items/7') })
      await kovo.diff({ probe: () => send('member') })
      kovo.bind({ afterRead: await kovo.http('member', '/items/7') })`,
    args: { effect: 'resource_deletion', statePath: ['item', 'id'] },
  }) as Promise<ProofScriptOutcome>
}

describe('step_up_bypass end to end on a route with no factor gate', () => {
  it('a team-membership refusal never confirms a factor bypass (0 FP)', async t => {
    const out = await proveOnTeamRoute(t)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'missing_protocol_state_custody', out.hint ?? '')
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
  it('a jar cookie replaces the script pair of the same name', () => {
    const script = { Cookie: 'theme=dark; current_org=org-a', accept: '*/*' }
    const plane = (hmac: string) => wireJarCookiePlaneOf(script, jarFact({ current_org: [hmac] }))
    assert.deepEqual(plane('hmac-org-b'), {
      Cookie: 'theme=dark; current_org=hmac-org-b',
      accept: '*/*',
    })
    assert.notDeepEqual(plane('hmac-org-a'), plane('hmac-org-b'), 'a jar org switch diverges')
    assert.deepEqual(plane('hmac-org-a'), plane('hmac-org-a'), 'the same jar value still pairs')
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
