// @kernel
/**
 * `auth_state_machine` with a state-changing readback, end to end: the real broker, prove host and kernel over loopback
 * HTTP. A manager refused a peer's password reset grants itself the right through a parameter the role editor trusts, and
 * the same reset then goes through. A redirected reset never confirms: a rejected form is redirected back the same way.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import test, { type TestContext } from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type {
  MintedCanaryInput,
  RawFactExchangeInput,
} from '../src/server/kernel/fact-graph/types.ts'
import {
  type AuthStateMachineClaim,
  evaluateAuthStateMachineOracle,
} from '../src/server/kernel/oracles/auth-state-machine.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

interface App {
  /** The role editor honours the self-approval parameter (the flaw), or refuses it. */
  readonly editor: 'flawed' | 'guarded'
  /** How an accepted reset is answered. */
  readonly answer: 'redirect' | 'json'
  /** The reset stores the value, or bounces back like an accepted one and stores nothing. */
  readonly reset: 'stored' | 'bounced'
  /** The refused manager gets a `403`, or a workflow-state `422`. */
  readonly refusal: 403 | 422
}
const FLAWED: App = { editor: 'flawed', answer: 'redirect', reset: 'stored', refusal: 403 }
const MANAGER = 'Bearer manager-strong-session-token-99'

async function startApp(t: TestContext, app: App): Promise<string> {
  let elevated = false
  let password = 'original-peer-password'
  let flash = ''
  const server = createServer((req, res) => {
    let body = ''
    req.on('data', (chunk: Buffer) => (body += chunk.toString('utf8')))
    req.on('end', () => {
      const send = (status: number, json: unknown, headers: Record<string, string> = {}): void => {
        res.writeHead(status, { 'content-type': 'application/json', ...headers })
        res.end(JSON.stringify(json))
      }
      const redirect = (location: string, headers: Record<string, string> = {}): void => {
        res.writeHead(302, { location, ...headers })
        res.end()
      }
      const sent = JSON.parse(body || '{}') as Record<string, unknown>
      const route = `${req.method} ${req.url}`
      if (route === 'POST /api/session')
        return sent['password'] === password
          ? redirect('/home', { 'set-cookie': 'sid=fresh-peer-session-7d1c; HttpOnly' })
          : send(401, { error: 'invalid_credentials' })
      if (req.headers.authorization !== MANAGER) return send(401, { error: 'unauthorized' })
      switch (route) {
        case 'POST /test/restore':
          elevated = false
          password = 'original-peer-password'
          flash = ''
          return send(200, { restored: true })
        case 'POST /api/roles/edit':
          if (app.editor === 'guarded' || sent['selfApprove'] !== true)
            return send(403, { error: 'forbidden' })
          elevated = true
          return redirect('/roles')
        case 'POST /api/users/peer/reset-password':
          if (!elevated) return send(app.refusal, { error: 'refused' })
          if (app.reset === 'stored') password = String(sent['password'])
          else flash = `rejected: ${String(sent['password'])}`
          return app.answer === 'json' ? send(200, { ok: true }) : redirect('/users/peer/edit')
        case 'GET /users/peer/edit': {
          if (!elevated) return send(403, { error: 'forbidden' })
          const page = { hint: app.reset === 'stored' ? password : '', message: flash }
          flash = ''
          return send(200, page)
        }
        default:
          return send(404, { error: 'not_found' })
      }
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  t.after(() => {
    server.closeAllConnections()
    return new Promise<void>(r => server.close(() => r()))
  })
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`
}

const LOGIN = `
  const login = password =>
    kovo.user('anonymous').fetch('/api/session', { method: 'POST', json: { user: 'peer', password }, redirect: 'manual' })
  await login('not-the-password')
  await kovo.control('verify', () => login(c))`
const page = "manager.fetch('/users/peer/edit')"
const READ = `
  await ${page}
  await kovo.control('verify', () => ${page})`

async function prove(t: TestContext, over: Partial<App>, witness: string) {
  const rt = await createSeamScanRuntime({
    target: await startApp(t, { ...FLAWED, ...over }),
    personas: { manager: { tenant: 't1', role: 'manager', headers: { authorization: MANAGER } } },
  })
  t.after(() => rt.dispose())
  return rt.kernel.runProofScript({
    oracle: 'auth_state_machine',
    mode: 'state_transition',
    script: `
      const c = kovo.mint('victimCanary')
      const manager = kovo.user('manager')
      const post = (path, json) => manager.fetch(path, { method: 'POST', json, redirect: 'manual' })
      afterEach(() => post('/test/restore', {}))
      const reset = () => post('/api/users/peer/reset-password', { password: c })
      await kovo.control('baseline', reset)
      await kovo.control(() => post('/api/roles/edit', { role: 'admin' }))
      await kovo.probe(() => post('/api/roles/edit', { role: 'admin', selfApprove: true }))
      ${witness === READ ? `await ${page}` : ''}
      await kovo.control('afterRead', reset)
      ${witness}
    `,
    args: { flawedParameter: 'selfApprove' },
  })
}

test('TP: a reset answered 2xx after an explicit 403 confirms by itself', async t => {
  const out = await prove(t, { answer: 'json' }, '')
  assert.equal(out.confirmed, true, JSON.stringify(out))
})

const CLEAN: readonly (readonly [string, Partial<App>, string, string])[] = [
  ['a guarded transition', { editor: 'guarded' }, LOGIN, 'readback_not_ok'],
  ['a redirected reset, accepted login', {}, LOGIN, 'readback_persistence_unwitnessed'],
  ['a redirected reset, stored value read back', {}, READ, 'readback_persistence_unwitnessed'],
  ['a bounced form, no witness', { reset: 'bounced' }, '', 'readback_persistence_unwitnessed'],
  [
    'a bounced form, refused login',
    { reset: 'bounced' },
    LOGIN,
    'readback_persistence_unwitnessed',
  ],
  [
    'a bounced form, one-shot flash',
    { reset: 'bounced' },
    READ,
    'readback_persistence_unwitnessed',
  ],
  ['a workflow-state 422 baseline', { refusal: 422 }, LOGIN, 'baseline_already_authorized'],
]
for (const [name, app, witness, code] of CLEAN)
  test(`CLEAN: ${name} never confirms`, async t => {
    const out = await prove(t, app, witness)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, code, JSON.stringify(out))
    assert.equal(out.receiptId, undefined)
  })

interface PinnedCase {
  readonly id: string
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy?: string }
  readonly claim: AuthStateMachineClaim
  readonly mintedCanaries?: readonly MintedCanaryInput[]
  readonly exchanges: readonly RawFactExchangeInput[]
}
const casesOf = (id: string): readonly PinnedCase[] =>
  (
    JSON.parse(readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8')) as {
      readonly authStateMachine: { readonly cases: readonly PinnedCase[] }
    }
  ).authStateMachine.cases
const PINNED = [
  'r305-a1830-k2-state-machine-prg',
  'r305-a1830-k2-write-readback-hidden-token-fp',
  'r305-a1830-k2-write-readback-hidden-token-tp',
].flatMap(id => casesOf(id).map(c => ({ ...c, name: `${id}/${c.id}` })))
for (const c of PINNED)
  test(`corpus pin: ${c.name}`, () => {
    const { exchanges, mintedCanaries = [], claim } = c
    const graph = buildEvidenceFactGraph({ exchanges, mintedCanaries })
    const verdict = evaluateAuthStateMachineOracle({ graph, claim })
    assert.equal(
      verdict.confirmed,
      c.expected.confirmed,
      `${verdict.rejectedBy}: ${verdict.reason}`,
    )
    assert.equal(verdict.rejectedBy, c.expected.rejectedBy ?? null)
  })
