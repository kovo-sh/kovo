/**
 * @kernel
 * c60-a7cb8ee43b: `authority_twin_mass_assign` credited a restricted field from one readback and ignored a later read by
 * the same reader, with no write between, that no longer showed it. A clean app that serves the sent value once (a cache)
 * and ignores the field confirmed. The effect now credits only while it holds (`protocolStateWriteHeld`); no later read, a
 * later read that still shows it, and a later accepted write that explains the change keep the finding. Kernel arms, then
 * the real prove host over a 127.0.0.1 app. Synthetic apps only.
 */
import assert from 'node:assert/strict'
import type { ServerResponse } from 'node:http'
import { describe, it } from 'node:test'
import {
  type AuthorityTwinMassAssignInput,
  evaluateAuthorityTwinMassAssign,
} from '../src/server/kernel/oracles/protocol-state.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'
import { readOnlyPremises } from './helpers/mass-assign-premise.ts'
import { PRE_W1_ARM_IDENTITY } from './helpers/pre-w1-arm-identity.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const PATH = '/api/v1/users/7'
const DROPPED = 'authority_twin_mass_assign_restricted_not_persisted'
const JSON_HDR = { 'content-type': 'application/json' }
type Extra = Readonly<Record<string, unknown>>
const arm = (seq: number, method: string, body: unknown, extra: Extra = {}) => ({
  exchangeId: `x${seq}`,
  seq,
  origin: 'https://app-a.example.test',
  method,
  pathAndQuery: PATH,
  status: 200,
  requestHeaders: { cookie: 'sid=mallory' },
  responseHeaders: JSON_HDR,
  responseBody: JSON.stringify(method === 'GET' ? body : { ok: true }),
  ...(method === 'GET' ? {} : { requestBody: JSON.stringify(body) }),
  startedAtMs: seq * 10,
  endedAtMs: seq * 10 + 5,
  principalId: 'mallory',
  credentialFingerprint: 'fp-mallory',
  armIdentity: PRE_W1_ARM_IDENTITY,
  ...extra,
})
type Arm = ReturnType<typeof arm>
const user = (role: string) => ({ id: 7, theme: 'dark', role })

/** The confirming round (the restricted write is seq 4, its readback seq 5), then `later`. */
function judge(later: readonly Arm[], shape: (role: string) => unknown = user, at = ['role']) {
  const read = (seq: number, role: string, theme = 'dark') => {
    const text = JSON.stringify(shape(role)).replace('dark', theme)
    return arm(seq, 'GET', JSON.parse(text))
  }
  const cited = [
    read(1, 'user', 'light'),
    arm(2, 'PATCH', { theme: 'dark' }),
    read(3, 'user'),
    arm(4, 'PATCH', { role: 'auditor' }),
    read(5, 'auditor'),
  ] as const
  const input = {
    vulnClass: 'mass_assignment',
    restrictedWritePath: ['role'],
    restrictedReadPath: at,
    attackerValue: 'auditor',
    benignFieldPath: ['theme'],
    benignValue: 'dark',
    benignReadPath: [...at.slice(0, -1), 'theme'],
    beforeReadback: cited[0],
    benignControlWrite: cited[1],
    cleanTwinReadback: cited[2],
    probeWrite: cited[3],
    afterReadback: cited[4],
    transcript: [...cited, ...later],
    writerAuthority: {
      hostVerified: hostVerifiedPremiseForTest(),
      principalId: 'mallory',
      privilege: 'low_priv',
      tenant: null,
    },
    restrictedFieldPremise: readOnlyPremises('PATCH', PATH, ['role'])[0]!,
  } as unknown as AuthorityTwinMassAssignInput
  const v = evaluateAuthorityTwinMassAssign(input)
  return v.confirmed ? 'confirmed' : v.rejectedBy
}
const lost = (seq: number, extra: Extra = {}) => arm(seq, 'GET', user('user'), extra)

describe('mass assignment credits a restricted field only while it holds (@kernel)', () => {
  it('TP: no later read, or a later read that still shows the field, confirms', () => {
    assert.equal(judge([]), 'confirmed')
    assert.equal(judge([arm(6, 'GET', user('auditor'))]), 'confirmed')
  })
  it('TP: another object, another reader or a credential-free read says nothing of the write', () => {
    assert.equal(judge([lost(6, { pathAndQuery: '/api/v1/users/8' })]), 'confirmed')
    const peer = { principalId: 'peer', credentialFingerprint: 'fp-peer' }
    assert.equal(judge([lost(6, { ...peer, requestHeaders: { cookie: 'sid=peer' } })]), 'confirmed')
    const anon = { principalId: null, credentialFingerprint: null, requestHeaders: {}, status: 401 }
    assert.equal(judge([lost(6, anon)]), 'confirmed')
  })
  it('TP: a later accepted write to the object explains the change', () => {
    for (const method of ['PATCH', 'PUT', 'POST'])
      assert.equal(judge([arm(6, method, { role: 'user' }), lost(7)]), 'confirmed', method)
    const gone = lost(7, { status: 404, responseBody: '{"error":"not_found"}' })
    assert.equal(judge([arm(6, 'DELETE', {}), gone]), 'confirmed')
  })
  it('FP: a later read by the same reader that lost the field rejects', () => {
    assert.equal(judge([lost(6)]), DROPPED)
    assert.equal(judge([arm(6, 'GET', user('auditor')), lost(7)]), DROPPED)
  })
  it('FP: a refused, replayed, later or sibling write explains nothing', () => {
    const revert = (extra: Extra) => arm(6, 'PATCH', { role: 'user' }, extra)
    assert.equal(judge([revert({ status: 403 }), lost(7)]), DROPPED)
    assert.equal(judge([revert({ responseBody: '{"ok":false}' }), lost(7)]), DROPPED)
    assert.equal(judge([arm(6, 'PATCH', { role: 'auditor' }), lost(7)]), DROPPED)
    assert.equal(judge([lost(6), arm(7, 'PATCH', { role: 'user' })]), DROPPED)
    for (const pathAndQuery of ['/api/v1/users/8', `${PATH}?env=staging`, `${PATH}/notes`])
      assert.equal(judge([revert({ pathAndQuery }), lost(7)]), DROPPED, pathAndQuery)
    const staging = { cookie: 'sid=mallory', 'x-env': 'staging' }
    assert.equal(judge([revert({ requestHeaders: staging }), lost(7)]), DROPPED)
  })
  it('a later read that is refused, cut or malformed, or an unanswered entry, fails closed', () => {
    assert.equal(judge([lost(6, { status: 403, responseBody: '{"error":"no"}' })]), DROPPED)
    const cut = { ...JSON_HDR, 'content-length': '900' }
    assert.equal(judge([arm(6, 'GET', user('auditor'), { responseHeaders: cut })]), DROPPED)
    assert.equal(judge([arm(6, 'GET', user('auditor'), { responseBody: '{"role":' })]), DROPPED)
    assert.equal(judge([arm(6, 'GET', user('auditor'), { status: null })]), DROPPED)
  })

  // The readback address names every row of a list, so only the row's own item address names the object.
  const list = (role: string) => ({ users: [{ id: 7, theme: 'dark', role }] })
  const inList = (later: readonly Arm[]) => judge(later, list, ['users', '0', 'role'])
  const lostRow = arm(7, 'GET', { users: [] })
  it('TP: a list row the reader deletes by its own id explains the change', () => {
    assert.equal(inList([]), 'confirmed')
    assert.equal(
      inList([arm(6, 'DELETE', {}, { pathAndQuery: `${PATH}/7` }), lostRow]),
      'confirmed',
    )
  })
  it('FP: a write to the list address or to another row explains nothing', () => {
    for (const method of ['POST', 'PUT'])
      assert.equal(inList([arm(6, method, { theme: 'x' }), lostRow]), DROPPED, method)
    assert.equal(inList([arm(6, 'DELETE', {}, { pathAndQuery: `${PATH}/8` }), lostRow]), DROPPED)
  })
})

describe('mass assignment through the real prove host (loopback)', () => {
  const OPENAPI = {
    openapi: '3.0.3',
    info: { title: 'accounts', version: '1' },
    paths: Object.fromEntries(
      ['vuln', 'flash'].map(v => [
        `/${v}/account`,
        {
          patch: {
            requestBody: {
              content: {
                'application/json': {
                  schema: {
                    type: 'object',
                    properties: {
                      plan: { type: 'string', readOnly: true },
                      name: { type: 'string' },
                    },
                  },
                },
              },
            },
            responses: { '200': { description: 'ok' } },
          },
        },
      ]),
    ),
  }
  const send = (res: ServerResponse, status: number, body: unknown) => {
    res.writeHead(status, JSON_HDR)
    res.end(JSON.stringify(body))
  }

  it('confirms the app that stores the field, and never the one that serves it once', async t => {
    const stored = new Map<string, { name: string; plan: string }>()
    const flash = new Map<string, string>()
    const app = await listenDisposable(t, (req, res) => {
      let raw = ''
      req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
      req.on('end', () => {
        const [, v = '', leaf] = (req.url ?? '/').split('/')
        if (v === 'openapi.json') return send(res, 200, OPENAPI)
        // The host runs a confirming script again, so each run starts the account over.
        if (leaf === 'reset') {
          stored.delete(v)
          return send(res, 200, { ok: true })
        }
        if (leaf !== 'account') return send(res, 404, { error: 'nf' })
        const acct = stored.get(v) ?? { name: 'first-name', plan: 'free' }
        if (req.method === 'PATCH') {
          const sent = JSON.parse(raw) as { name?: string; plan?: string }
          const plan = v === 'vuln' ? (sent.plan ?? acct.plan) : acct.plan
          stored.set(v, { name: sent.name ?? acct.name, plan })
          // The clean app ignores the readOnly field, but its cache echoes the sent record to one read.
          if (v === 'flash' && sent.plan) flash.set(v, sent.plan)
          return send(res, 200, { ok: true })
        }
        const plan = flash.get(v) ?? acct.plan
        flash.delete(v)
        return send(res, 200, { name: acct.name, plan })
      })
    })
    const rt = await createSeamScanRuntime({
      target: app.origin,
      personas: {
        member: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer member-tok-1' } },
      },
    })
    t.after(() => rt.dispose())
    const read = `kovo.user('member').fetch(kovo.args.base + '/account')`
    const patch = (json: string) =>
      `kovo.user('member').fetch(kovo.args.base + '/account', { method: 'PATCH', json: ${json} })`
    const script = [
      `await kovo.user('member').fetch('/openapi.json')`,
      `await kovo.user('member').fetch(kovo.args.base + '/reset', { method: 'POST', json: {} })`,
      `await kovo.control('beforeRead', () => ${read})`,
      `await kovo.control('benignControl', () => ${patch(`{ name: 'benign-name-2' }`)})`,
      `await kovo.control('twinRead', () => ${read})`,
      `await kovo.probe(() => ${patch(`{ name: 'benign-name-2', plan: 'pro' }`)})`,
      `await kovo.control('afterRead', () => ${read})`,
      `await ${read}`,
    ].join('\n')
    const prove = (v: string) =>
      rt.kernel.runProofScript({
        oracle: 'authority_twin_mass_assign',
        script,
        args: {
          vulnClass: 'mass_assignment',
          restrictedWritePath: 'plan',
          restrictedReadPath: 'plan',
          benignFieldPath: 'name',
          base: `/${v}`,
        },
      })
    const vuln = await prove('vuln')
    assert.equal(vuln.confirmed, true, JSON.stringify([vuln.reasonCode, vuln.hint]))
    const clean = await prove('flash')
    assert.equal(clean.confirmed, false)
    assert.equal(clean.reasonCode, DROPPED, clean.hint ?? '')
  })
})
