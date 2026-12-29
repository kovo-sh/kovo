/**
 * @kernel
 * P0 kernel-r305-qa-recall-db70f3-bdde51b7fdd1-p0-b45e55cb39: a retry of an earlier write under its old idempotency key
 * runs nothing, yet it explained why a value the app served once was gone. A later write ends the write-held window only
 * when no replay may have answered it. The window claim itself, then the real prove host over a 127.0.0.1 app that keeps
 * an idempotency store. A key header the round's own requests lack may select another resource, so even a fresh one fails
 * closed (an accepted sound limit); no key, or a fresh one in the body, still ends the window. Synthetic apps only.
 */
import assert from 'node:assert/strict'
import type { ServerResponse } from 'node:http'
import { describe, it } from 'node:test'
import * as H from '../src/server/kernel/oracles/protocol-state-helpers.ts'
import {
  armOperation,
  canaryReadbackDelta,
  readbackPayloadOf,
  writeAccepted,
} from '../src/server/kernel/oracles/protocol-state-readback.ts'
import { sealArms } from '../src/server/kernel/support/protocol-state-arms-view.ts'
import { creditedWriteClaim } from '../src/server/kernel/support/protocol-state-prerequisite.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const JSON_HDR = { 'content-type': 'application/json' }
type Headers = Readonly<Record<string, string>>

describe('a later write ends the window only as its own execution (@kernel)', () => {
  const arm = (seq: number, method: string, body: unknown, key: string | null = null) => ({
    exchangeId: `x${seq}`,
    seq,
    origin: 'https://app-a.example.test',
    method,
    pathAndQuery: '/api/v1/users/7',
    status: 200,
    requestHeaders: (key === null ? {} : { 'Idempotency-Key': key }) as Headers | undefined,
    responseHeaders: JSON_HDR as Headers,
    responseBody: JSON.stringify(method === 'GET' ? body : { ok: true }),
    ...(method === 'GET' ? {} : { requestBody: JSON.stringify(body) }),
    startedAtMs: seq * 10,
    endedAtMs: seq * 10 + 5,
    principalId: 'mallory',
    credentialFingerprint: 'fp-mallory',
  })
  type Arm = ReturnType<typeof arm>
  const cited = [
    arm(2, 'GET', { id: 7, role: 'user' }),
    arm(3, 'PATCH', { role: 'auditor' }),
    arm(4, 'GET', { id: 7, role: 'auditor' }),
  ] as const
  const restore = (over: Partial<Arm> = {}): Arm => ({
    ...arm(6, 'PATCH', { role: 'user' }, 'k-1'),
    ...over,
  })
  const ends = (later: Arm, others: readonly Arm[] = []): boolean =>
    creditedWriteClaim({
      arms: cited,
      inert: [],
      round: [...cited, ...others, later],
      shownAt: [['role']],
      sentAt: [['role']],
      stillShown: () => false,
      deps: {
        H,
        readbackPayloadOf,
        armOperation,
        canaryReadbackDelta,
        sealArms: xs =>
          sealArms(xs, {
            decodeJson: t => JSON.parse(t) as unknown,
            isAccepted: H.isAccepted,
            isStructuredFailure: H.isStructuredFailure,
            writeAccepted,
            responseJsonReading: (view, r) => {
              const json = view.responseJson(r)
              return { kind: 'observed', value: 'kind' in json ? undefined : view.read(json) }
            },
            formFields: H.formFields,
          }),
      },
    }).writesTarget(later)
  const setup = (key: string) => arm(1, 'PATCH', { role: 'user' }, key)

  it('TP twin: no key leaves the write its own execution', () => {
    assert.equal(ends(restore({ requestHeaders: {} })), true)
    assert.equal(ends(restore({ requestHeaders: {} }), [setup('k-1')]), true)
  })
  it('sound limit: a fresh key, or one first used later, ends nothing', () => {
    assert.equal(ends(restore()), false)
    assert.equal(ends(restore(), [setup('k-0')]), false)
    assert.equal(ends(restore(), [arm(8, 'PATCH', { role: 'user' }, 'k-1')]), false)
  })
  it('FP twin: a key some request may have carried before it never does', () => {
    assert.equal(ends(restore(), [setup('k-1')]), false)
    assert.equal(ends(restore(), [{ ...setup('k-1'), status: 500 }]), false)
    assert.equal(ends(restore(), [{ ...setup('k-0'), requestHeaders: undefined }]), false)
    const inFlight = {
      ...arm(7, 'PATCH', {}, 'k-1'),
      startedAtMs: 62,
      sentOrder: 60,
      doneOrder: 70,
    }
    assert.equal(ends(restore({ sentOrder: 61, doneOrder: 65 } as Partial<Arm>), [inFlight]), false)
  })
  const bodyKeyed = (seq: number, key: string) =>
    arm(seq, 'PATCH', { role: 'user', idempotency_key: key })
  it('TP twin: a fresh key in the body leaves the write its own execution', () => {
    assert.equal(ends(bodyKeyed(6, 'k-1')), true)
    assert.equal(ends(bodyKeyed(6, 'k-1'), [bodyKeyed(1, 'k-0')]), true)
  })
  it('FP twin: a key an earlier body or header carried never does', () => {
    assert.equal(ends(bodyKeyed(6, 'k-1'), [bodyKeyed(1, 'k-1')]), false)
    assert.equal(ends(bodyKeyed(6, 'k-1'), [setup('k-1')]), false)
    assert.equal(ends(bodyKeyed(6, 'k-1'), [{ ...setup('k-0'), requestBody: '{"role":' }]), false)
  })
  it('FP twin: a response that attests a replay never does', () => {
    const answered = (h: Headers) =>
      restore({ requestHeaders: {}, responseHeaders: { ...JSON_HDR, ...h } })
    assert.equal(ends(answered({ 'Idempotent-Replayed': 'true' })), false)
    assert.equal(ends(answered({ 'Idempotent-Replayed': 'false' })), true)
    const echoed = { ...JSON_HDR, 'Idempotent-Replayed': 'false', 'Idempotency-Key': 'k-1' }
    assert.equal(ends({ ...bodyKeyed(6, 'k-1'), responseHeaders: echoed }), true)
  })
})

describe('an idempotent retry through the real prove host (loopback)', () => {
  const account = {
    patch: {
      requestBody: {
        content: {
          'application/json': {
            schema: {
              type: 'object',
              properties: { plan: { type: 'string', readOnly: true }, name: { type: 'string' } },
            },
          },
        },
      },
      responses: { '200': { description: 'ok' } },
    },
  }
  const OPENAPI = {
    openapi: '3.0.3',
    info: { title: 'accounts', version: '1' },
    paths: { '/vuln/account': account, '/flash/account': account },
  }
  const send = (res: ServerResponse, status: number, body: unknown) => {
    res.writeHead(status, JSON_HDR)
    res.end(JSON.stringify(body))
  }

  it('confirms the app that stores the field and is restored, never the one that serves it once', async t => {
    const stored = new Map<string, { name: string; plan: string }>()
    const flash = new Map<string, string>()
    const used = new Set<string>()
    const app = await listenDisposable(t, (req, res) => {
      let raw = ''
      req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
      req.on('end', () => {
        const [, v = '', leaf] = (req.url ?? '/').split('/')
        if (v === 'openapi.json') return send(res, 200, OPENAPI)
        // The host runs a confirming script again, so each run starts the account and the key store over.
        if (leaf === 'reset') {
          stored.delete(v)
          used.clear()
          return send(res, 200, { ok: true })
        }
        if (leaf !== 'account') return send(res, 404, { error: 'nf' })
        const acct = stored.get(v) ?? { name: 'first-name', plan: 'free' }
        if (req.method === 'PATCH') {
          const key = req.headers['idempotency-key']
          if (typeof key === 'string' && used.has(key)) return send(res, 200, { ok: true })
          if (typeof key === 'string') used.add(key)
          const sent = JSON.parse(raw) as { name?: string; plan?: string }
          const plan = v === 'vuln' ? (sent.plan ?? acct.plan) : acct.plan
          stored.set(v, { name: sent.name ?? acct.name, plan })
          if (v === 'flash' && sent.plan) flash.set(v, sent.plan)
          return send(res, 200, { ok: true })
        }
        const plan = flash.get(v) ?? acct.plan
        // The clean app never stores the readOnly field, but its cache echoes the sent record to one read.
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
    const patch = (json: string, key: string | null = null) =>
      `kovo.user('member').fetch(kovo.args.base + '/account', { method: 'PATCH', json: ${json}` +
      `${key === null ? '' : `, headers: { 'Idempotency-Key': '${key}' }`} })`
    const prove = (v: string, retryKey: string | null) =>
      rt.kernel.runProofScript({
        oracle: 'authority_twin_mass_assign',
        script: [
          `await kovo.user('member').fetch('/openapi.json')`,
          `await kovo.user('member').fetch(kovo.args.base + '/reset', { method: 'POST', json: {} })`,
          `await ${patch(`{ name: 'setup-name-1', plan: 'free' }`, 'setup-1')}`,
          `await ${read}`,
          `await kovo.control('beforeRead', () => ${read})`,
          `await kovo.control('benignControl', () => ${patch(`{ name: 'benign-name-2' }`)})`,
          `await kovo.control('twinRead', () => ${read})`,
          `await kovo.probe(() => ${patch(`{ name: 'benign-name-2', plan: 'pro' }`)})`,
          `await kovo.control('afterRead', () => ${read})`,
          `await ${patch(`{ name: 'setup-name-1', plan: 'free' }`, retryKey)}`,
          // Tagged, so the retry sits inside the evidence window: the host refuses only a write after the last tag.
          `await kovo.control('aliveAfter', () => ${read})`,
        ].join('\n'),
        args: {
          vulnClass: 'mass_assignment',
          restrictedWritePath: 'plan',
          restrictedReadPath: 'plan',
          benignFieldPath: 'name',
          base: `/${v}`,
        },
      })
    const vuln = await prove('vuln', null)
    assert.equal(vuln.confirmed, true, JSON.stringify([vuln.reasonCode, vuln.hint]))
    const clean = await prove('flash', 'setup-1')
    assert.equal(clean.confirmed, false)
    const dropped = 'authority_twin_mass_assign_restricted_not_persisted'
    assert.equal(clean.reasonCode, dropped, clean.hint ?? '')
  })
})
