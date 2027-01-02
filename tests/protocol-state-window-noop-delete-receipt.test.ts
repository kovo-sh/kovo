/**
 * @kernel
 * A later write ends the readback window of `csrf_bypass` and `authority_twin_mass_assign` only when it touched the
 * credited row. A `DELETE` whose whole answer is `{"deleted":0}` explains nothing, so a later read that lost the value
 * still rejects. Any other answer (a count of other rows, a second member, a returned row, a result code) says nothing
 * about the credited row: the finding stays. Kernel arms, then the real prove host over a 127.0.0.1
 * cookie-session app that serves the written row once and then drops it. Synthetic apps only.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import type { ServerResponse } from 'node:http'
import { describe, it } from 'node:test'
import { evaluateFuzzSubject } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import {
  type AuthorityTwinMassAssignInput,
  type CsrfBypassInput,
  evaluateAuthorityTwinMassAssign,
  evaluateCsrfBypass,
  evaluateStepUpFactorBypass,
  type StepUpFactorBypassInput,
} from '../src/server/kernel/oracles/protocol-state.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'
import { readOnlyPremises } from './helpers/mass-assign-premise.ts'
import { PRE_W1_ARM_IDENTITY } from './helpers/pre-w1-arm-identity.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const ORIGIN = 'https://app-a.example.test'
const CROSS = 'https://other.example.net'
const PATH = '/api/v1/posts'
const CANARY = 'kovo-csrf-canary-5c2e8b0d47'
const CSRF_DROPPED = 'csrf_bypass_state_not_persisted'
const MASS_DROPPED = 'authority_twin_mass_assign_restricted_not_persisted'
const JSON_HDR = { 'content-type': 'application/json' }
type Extra = Readonly<Record<string, unknown>>

const arm = (seq: number, method: string, body: unknown, extra: Extra = {}) => ({
  exchangeId: `x${seq}`,
  seq,
  origin: ORIGIN,
  method,
  pathAndQuery: PATH,
  status: 200,
  requestHeaders: { cookie: 'sid=victim' },
  responseHeaders: JSON_HDR,
  responseBody: JSON.stringify(method === 'GET' ? body : { ok: true }),
  ...(method === 'GET' ? {} : { requestJson: body, requestBody: JSON.stringify(body) }),
  startedAtMs: seq * 10,
  endedAtMs: seq * 10 + 5,
  principalId: 'victim',
  credentialFingerprint: 'fp-victim',
  armIdentity: PRE_W1_ARM_IDENTITY,
  ...extra,
})
type Arm = ReturnType<typeof arm>
type Verdict = { readonly confirmed: boolean; readonly rejectedBy: string | null }
const outcome = (v: Verdict) => (v.confirmed ? 'confirmed' : v.rejectedBy)

const posts = (...texts: readonly string[]) => texts.map((bio, i) => ({ id: `p-${i + 1}`, bio }))

/** The cross-site write is seq 4 and its list readback, which shows the canary on row `p-2`, seq 5; then `later`. */
function judgeCsrf(later: readonly Arm[]) {
  const token = { credentialCarrier: 'cookie' }
  const valid = arm(1, 'POST', { bio: 'control-bio' }, { ...token, requestOrigin: ORIGIN })
  const anonymous = { requestHeaders: {}, principalId: null, credentialFingerprint: null }
  const refused = { status: 401, responseBody: '{"error":"login_required"}', requestOrigin: CROSS }
  const unauth = arm(2, 'POST', { bio: 'unauth-bio' }, { ...anonymous, ...refused })
  const form = {
    cookie: 'sid=victim',
    origin: CROSS,
    'sec-fetch-site': 'cross-site',
    'content-type': 'application/x-www-form-urlencoded',
  }
  const probe = arm(
    4,
    'POST',
    { bio: CANARY },
    { ...token, requestOrigin: CROSS, requestHeaders: form, requestBody: `bio=${CANARY}` },
  )
  const [before, after] = [arm(3, 'GET', posts('first')), arm(5, 'GET', posts('first', CANARY))]
  const input = {
    canary: CANARY,
    validCsrfControl: { ...valid, csrfToken: 'valid' },
    unauthControl: { ...unauth, csrfToken: 'missing' },
    crossOriginProbe: { ...probe, csrfToken: 'missing' },
    beforeReadback: before,
    afterReadback: after,
    transcript: [valid, unauth, before, probe, after, ...later],
    sessionCookieSameSite: 'None',
  } as unknown as CsrfBypassInput
  return outcome(evaluateCsrfBypass(input))
}

/** The restricted write is seq 4 and its list readback, which shows the role on row `p-2`, seq 5; then `later`. */
function judgeMassAssign(later: readonly Arm[]) {
  const users = (role: string, theme = 'dark') => ({ users: [{ id: 'p-2', theme, role }] })
  const cited = [
    arm(1, 'GET', users('user', 'light')),
    arm(2, 'PATCH', { theme: 'dark' }),
    arm(3, 'GET', users('user')),
    arm(4, 'PATCH', { role: 'auditor' }),
    arm(5, 'GET', users('auditor')),
  ] as const
  const input = {
    vulnClass: 'mass_assignment',
    restrictedWritePath: ['role'],
    restrictedReadPath: ['users', '0', 'role'],
    attackerValue: 'auditor',
    benignFieldPath: ['theme'],
    benignValue: 'dark',
    benignReadPath: ['users', '0', 'theme'],
    beforeReadback: cited[0],
    benignControlWrite: cited[1],
    cleanTwinReadback: cited[2],
    probeWrite: cited[3],
    afterReadback: cited[4],
    transcript: [...cited, ...later],
    writerAuthority: {
      hostVerified: hostVerifiedPremiseForTest(),
      principalId: 'victim',
      privilege: 'low_priv',
      tenant: null,
    },
    restrictedFieldPremise: readOnlyPremises('PATCH', PATH, ['role'])[0]!,
  } as unknown as AuthorityTwinMassAssignInput
  return outcome(evaluateAuthorityTwinMassAssign(input))
}

/** A later exchange of the recorded step-up round: a delete of the rebound record, or the read that lost it. */
function judgeStepUp(later: readonly Arm[]) {
  const file = new URL('./parity/corpus/qa-c60-ab03efb01b-stepup-held-fp.json', import.meta.url)
  const { r305Pins } = JSON.parse(readFileSync(file, 'utf8')) as {
    readonly r305Pins: readonly { readonly id: string; readonly input: StepUpFactorBypassInput }[]
  }
  const input = r305Pins.find(p => p.id === 'identity-rebind-still-holds-tp')!.input
  const { beforeStateReadback: before, afterStateReadback: after } = input
  const seen = [before, input.factorlessProbe, after, ...input.transcript]
  const top = (key: 'seq' | 'endedAtMs') => Math.max(...seen.map(x => Number(x?.[key] ?? 0)))
  const [seq, end] = [top('seq'), top('endedAtMs')]
  const added = later.map((x, i) => ({
    ...(x.method === 'DELETE' ? after : before),
    ...(x.method === 'DELETE'
      ? { method: 'DELETE', responseBody: x.responseBody, status: x.status }
      : {}),
    exchangeId: `later-${i}`,
    seq: seq + i + 1,
    startedAtMs: end + 100 * (i + 1),
    endedAtMs: end + 100 * (i + 1) + 5,
  }))
  const transcript = [...input.transcript, ...added]
  return outcome(evaluateStepUpFactorBypass({ ...input, transcript } as StepUpFactorBypassInput))
}
const reboundRow = (): object => {
  const file = new URL('./parity/corpus/qa-c60-ab03efb01b-stepup-held-fp.json', import.meta.url)
  const { r305Pins } = JSON.parse(readFileSync(file, 'utf8'))
  return JSON.parse(r305Pins[7].input.afterStateReadback.responseBody) as object
}

const remove = (extra: Extra) => arm(6, 'DELETE', {}, { pathAndQuery: `${PATH}/p-2`, ...extra })
const answered = (body: unknown) => remove({ responseBody: JSON.stringify(body) })
const JUDGES = [
  {
    name: 'csrf_bypass',
    judge: judgeCsrf,
    dropped: CSRF_DROPPED,
    lost: posts('first'),
    row: { id: 'p-2', bio: CANARY },
  },
  {
    name: 'authority_twin_mass_assign',
    judge: judgeMassAssign,
    dropped: MASS_DROPPED,
    lost: { users: [] },
    row: { id: 'p-2', theme: 'dark', role: 'auditor' },
  },
  {
    name: 'step_up_bypass',
    judge: judgeStepUp,
    dropped: 'step_up_bypass_state_not_persisted',
    lost: null,
    row: reboundRow(),
  },
] as const

for (const { name, judge, dropped, lost, row } of JUDGES) {
  const lostRow = arm(7, 'GET', lost)
  describe(`${name}: a later delete ends the window only when it touched the row (@kernel)`, () => {
    it('control: the round alone confirms, and a later read that lost the row rejects', () => {
      assert.equal(judge([]), 'confirmed')
      assert.equal(judge([lostRow]), dropped)
    })
    it('TP: a delete answered {"deleted":1} or 204 explains the missing row', () => {
      assert.equal(judge([answered({ deleted: 1 }), lostRow]), 'confirmed')
      const noContent = remove({ status: 204, responseHeaders: {}, responseBody: '' })
      assert.equal(judge([noContent, lostRow]), 'confirmed')
    })
    it('FP: a delete whose whole answer is a zero deleted-row count explains nothing', () => {
      assert.equal(judge([answered({ deleted: 0 }), lostRow]), dropped)
    })
    it('TP: a zero count of other rows leaves the delete as the reason', () => {
      for (const body of [
        { ok: true, affectedComments: 0 },
        { success: true, affected_orders: 0 },
        { success: true, affectedUsers: [] },
        { id: 'p-2', comments: { deleted: 0 } },
        { ok: true, cascade: { deletedCount: 0 } },
        { ok: true, comments: { deleted: [] } },
      ])
        assert.equal(judge([answered(body), lostRow]), 'confirmed', JSON.stringify(body))
    })
    it('TP: a soft or queued delete beside a zero count leaves the delete as the reason', () => {
      for (const body of [
        { deleted: 0, archived: true },
        { deleted: 0, status: 'archived' },
        { id: 'p-2', deleted: 0 },
      ])
        assert.equal(judge([answered(body), lostRow]), 'confirmed', JSON.stringify(body))
      const queued = remove({ status: 202, responseBody: '{"deleted":0}' })
      assert.equal(judge([queued, lostRow]), 'confirmed')
    })
    it('TP: a zero, false or empty list that is no deleted-row count leaves the delete as the reason', () => {
      for (const body of [
        { ...row, suspended: false },
        { ...row, views: 0, tags: [] },
        { ...row, deleted: 0 },
        { item: row, pinned: false },
        { id: 'p-2', pinned: false },
        { success: true, errors: [] },
        { success: true, failed: 0 },
        { code: 0, message: 'ok', data: null },
        { ok: true, deletedComments: 0 },
        [],
      ])
        assert.equal(judge([answered(body), lostRow]), 'confirmed', JSON.stringify(body))
    })
    it('TP: a mixed answer, zero in one count and not in another, leaves the delete as the reason', () => {
      for (const body of [
        { deleted: 1, failed: 0 },
        { deleted: ['p-2'], affected: 0 },
        { deleted: 0, archived: 1 },
        { deleted: [], trashed: ['p-2'] },
        { deleted: true, affected: 0 },
      ])
        assert.equal(judge([answered(body), lostRow]), 'confirmed', JSON.stringify(body))
    })
  })
}

describe('parity cases of a later delete with a zero count (@kernel)', () => {
  interface Pin {
    readonly id: string
    readonly side: 'fp' | 'tp'
    readonly oracle: string
    readonly expectedRejectedBy?: string
    readonly input: Record<string, unknown>
  }
  const cases = {
    'v007-fp-prereq-noop-delete-fp': ['fp', 'tp'],
    'r305-v007-spaced-zero-receipt-8ae9a310a5-fp': ['fp'],
    'r305-v007-other-rows-zero-count-8ae9a310a5-tp': ['tp'],
  }
  for (const [name, sides] of Object.entries(cases)) {
    const file = new URL(`./parity/corpus/${name}.json`, import.meta.url)
    const { r305Pins } = JSON.parse(readFileSync(file, 'utf8')) as {
      readonly r305Pins: readonly Pin[]
    }
    it(`${name} pins its sides`, () =>
      assert.deepEqual([...new Set(r305Pins.map(p => p.side))].sort(), sides))
    for (const { id, side, oracle, input, expectedRejectedBy } of r305Pins)
      it(`${side} twin: ${id}`, () => {
        assert.deepEqual(evaluateFuzzSubject({ kind: 'oracle_input', oracle, input }), {
          confirmed: side === 'tp',
          rejectedBy: expectedRejectedBy ?? null,
        })
      })
  }
})

describe('csrf_bypass with a later delete through the real prove host (loopback)', () => {
  const SID = 'victim-session-5b02c7e19f4d8a36'
  const TOKEN = 'issued-token-3c8e1f7a92d0b45e'
  const send = (res: ServerResponse, status: number, body: unknown) => {
    res.writeHead(status, JSON_HDR)
    res.end(JSON.stringify(body))
  }
  interface Row {
    readonly id: string
    readonly bio: string
  }

  it('confirms the app that kept the row, and never the one that served it once', async t => {
    const apps = new Map(
      ['vuln', 'clean'].map(v => [v, { rows: [] as Row[], once: [] as Row[], next: 1 }]),
    )
    const receipts: string[] = []
    const app = await listenDisposable(t, (req, res) => {
      let raw = ''
      req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
      req.on('end', () => {
        const [, v = '', leaf, id] = (req.url ?? '/').split('/')
        const state = apps.get(v)
        if (!state) return send(res, 404, { error: 'not_found' })
        if (!(req.headers.cookie ?? '').includes(`sid=${SID}`))
          return send(res, 401, { error: 'login_required' })
        if (leaf === 'csrf') {
          res.setHeader('set-cookie', `sid=${SID}; Path=/; Secure; SameSite=None`)
          return send(res, 200, { token: TOKEN })
        }
        if (req.method === 'GET') return send(res, 200, [...state.rows, ...state.once.splice(0)])
        if (req.method === 'DELETE') {
          const kept = state.rows.filter(r => r.id !== id)
          const deleted = state.rows.length - kept.length
          state.rows = kept
          receipts.push(`${v}:${deleted}`)
          return send(res, 200, { deleted })
        }
        const row = { id: `p-${state.next++}`, bio: new URLSearchParams(raw).get('bio') ?? '' }
        // The clean app drops a token-less write, but one read is served from the write-through cache.
        const keeps = v === 'vuln' || req.headers['x-csrf-token'] === TOKEN
        ;(keeps ? state.rows : state.once).push(row)
        return send(res, 200, { ok: true })
      })
    })
    const rt = await createSeamScanRuntime({
      target: app.origin,
      personas: { victim: { tenant: 't1', role: 'member', cookies: { sid: SID } } },
    })
    t.after(() => rt.dispose())
    const script = `
      const c = kovo.mint('mutationCanary')
      const url = kovo.args.base + '/posts'
      const victim = kovo.user('victim')
      const token = (await (await victim.fetch(kovo.args.base + '/csrf')).json()).token
      const headers = { 'x-csrf-token': token }
      await kovo.control(() => victim.fetch(url, { method: 'POST', headers, form: { bio: 'ctl-bio-1' } }))
      await kovo.control('unauthControl', () => kovo.users.anon.fetch(url, { method: 'POST', form: { bio: 'anon-bio-1' } }))
      await kovo.control('beforeRead', () => victim.fetch(url))
      await kovo.probe(() => victim.fetch(url, {
        method: 'POST', headers: {
          origin: 'https://fixture-d.invalid', 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'navigate',
        }, form: { bio: c }, csrf: 'omit',
      }))
      const shown = await kovo.control('afterRead', () => victim.fetch(url))
      const row = (await shown.json()).find(r => r.bio === c)
      await victim.fetch(url + '/' + row.id, { method: 'DELETE', csrf: 'omit' })
      await victim.fetch(url)`
    const prove = (v: string) =>
      rt.kernel.runProofScript({ oracle: 'csrf_bypass', script, args: { base: `/${v}` } })
    const vuln = await prove('vuln')
    assert.equal(vuln.confirmed, true, JSON.stringify([vuln.reasonCode, vuln.hint]))
    const clean = await prove('clean')
    assert.ok(receipts.includes('vuln:1') && receipts.includes('clean:0'), receipts.join())
    assert.equal(clean.confirmed, false, 'the clean app never kept the cross-site write')
    assert.equal(clean.reasonCode, CSRF_DROPPED, clean.hint ?? '')
  })
})
