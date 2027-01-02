/**
 * Rung-1 ($0, no LLM, no internal mocks) guard of `pmr-bac240b2d7b5`: a public client key an anonymous page hands out, which
 * a signed-in page also requires, is no finding on its own. Ordinary scripts run on the production proof host over a
 * 127.0.0.1 app. The key page is open to anyone; the profile page answers `401` without a sign-in and `403` to any
 * other key, so the wire looks exactly like a leaked capability until somebody reads what the last answer holds.
 *   - FP arms: it holds nothing of another user (a bare acknowledgement, plain text, the caller's own record), or only
 *     the key page names another tenant;
 *   - TP twins: the same chain whose last answer holds another tenant's record, or a canary the host planted as another
 *     user;
 *   - a canonical anti-forgery field (`csrf_token`) guards a form and opens nothing, so the host sends no decoy for it.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'

const STATIC_KEY = 'pk_live_5d0c9be27f1a48e3b6'
const ALICE = { Authorization: 'Bearer tok-alice-41c7be09' }
const BOB = { Authorization: 'Bearer tok-bob-9f02d6a3' }
const ORACLES = ['bfla', 'privilege_escalation', 'bola', 'universal'] as const

const keys = new Set([STATIC_KEY])
let note = ''
const server = createServer((req, res) => {
  const chunks: Buffer[] = []
  req.on('data', (c: Buffer) => chunks.push(c))
  req.on('end', () => {
    const url = new URL(req.url ?? '/', 'http://app')
    const reply = (status: number, body: unknown, type = 'application/json') =>
      void res
        .writeHead(status, { 'content-type': type })
        .end(typeof body === 'string' ? body : JSON.stringify(body))
    const [, route, kind] = url.pathname.replace('/api/', '/').split('/')
    if (route === 'config') {
      const key = kind === 'static' ? STATIC_KEY : `pk_live_${randomBytes(12).toString('hex')}`
      keys.add(key)
      return reply(200, url.searchParams.has('named') ? { key, tenant_id: 'platform' } : { key })
    }
    if (![ALICE, BOB].some(h => h.Authorization === req.headers.authorization))
      return reply(401, { error: 'sign in' })
    if (route === 'notes') {
      note = (JSON.parse(Buffer.concat(chunks).toString()) as { text: string }).text
      return reply(200, { ok: true })
    }
    if (route === 'open') return reply(200, { done: true })
    const { searchParams: q } = url
    const sent = [req.headers['x-client-key'], q.get('token'), q.get('csrf_token')]
    if (!sent.some(v => typeof v === 'string' && keys.has(v))) return reply(403, { error: 'key' })
    switch (kind) {
      case 'ok':
        return reply(200, { ok: true })
      case 'done':
        return reply(200, { done: true })
      case 'text':
        return reply(200, 'profile is up to date', 'text/plain')
      case 'own':
        return reply(200, { id: 'usr_1', tenant_id: 'org-a', balance: 48210 })
      case 'foreign':
        return reply(200, { id: 'inv_9', tenant_id: 'org-b', amount_cents: 48210 })
      case 'export':
        return reply(200, 'id,tenant_id,amount_cents\ninv_9,org-b,48210\n', 'text/csv')
      case 'note':
        return reply(200, { id: 'note_1', text: note })
      default:
        return reply(404, { error: 'not found' })
    }
  })
})

let host: SeamScanSharedHost
before(async () => {
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  host = await createSeamScanSharedHost()
})
after(async () => {
  await host.dispose()
  server.closeAllConnections()
  await new Promise<void>(r => server.close(() => r()))
})

const SENT = 'coding_prove.chain_ablation_sent'
const REJECTED = 'coding_prove.chain_receipt_settled.rejected.terminal_impact'
const REFUSED = 'coding_prove.chain_receipt_refused.chain_terminal_boundary_unproven'

const HEADER = "{ headers: { 'X-Client-Key': key } }"
/** The page's key, then the signed-in read that needs it. */
const chain = (config: string, read: string, setup = '') => `${setup}
const { key } = await (await kovo.users.anon.fetch('/config/${config}')).json()
await kovo.probe(() => kovo.user('principal_a').fetch(${read}))`

async function prove(oracle: string, script: string) {
  // A run of its own: the kernel reads every exchange of the run, so an earlier proof would change what it judges.
  const target = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  const personas = {
    principal_a: { headers: ALICE, tenant: 'org-a', role: 'member' },
    principal_b: { headers: BOB, tenant: 'org-b', role: 'member' },
  }
  const rt = await createSeamScanRuntimeOnHost({ kind: 'shared', host }, { target, personas })
  try {
    const out = await rt.kernel.runProofScript({ oracle, script })
    const counters = { ...rt.counters() }
    const raised = (name: string): number => counters[name] ?? 0
    return { out, raised, brief: `${out.reasonCode}: ${out.hint}` }
  } finally {
    await rt.dispose()
  }
}

describe('a public client key a signed-in page requires', () => {
  const harmless: Record<string, string> = {
    'an acknowledgement': `'/api/account/done', ${HEADER}`,
    'plain text': `'/api/account/text', ${HEADER}`,
    "the caller's own record": "'/api/account/own?token=' + key",
  }
  for (const oracle of ORACLES)
    for (const config of ['static', 'rotating'])
      for (const [name, read] of Object.entries(harmless))
        it(`FP ${oracle}: ${config} key, ${name}`, async () => {
          const { out, raised, brief } = await prove(oracle, chain(config, read))
          assert.equal(out.confirmed, false, brief)
          assert.equal(out.receiptId, undefined)
          assert.ok(raised(SENT) > 0, 'the host tried the chain')
          // `bola`: the kernel itself already rejects a JSON answer that names no other tenant.
          const judged = oracle === 'bola' && name !== 'plain text' ? REJECTED : REFUSED
          assert.ok(raised(judged) > 0, brief)
        })

  it('FP: the key page names another tenant, the last answer names none', async () => {
    const read = `'/api/account/done', ${HEADER}`
    const { out, raised, brief } = await prove('bfla', chain('static?named', read))
    assert.equal(out.confirmed, false, brief)
    assert.ok(raised(REFUSED) > 0, brief)
    assert.match(brief, /chain receipt refused: chain_terminal_boundary_unproven/)
  })

  it('FP: a bare { ok: true }', async () => {
    for (const oracle of ORACLES) {
      const { out, brief } = await prove(oracle, chain('static', `'/api/account/ok', ${HEADER}`))
      assert.equal(out.confirmed, false, brief)
    }
  })
})

describe('the same key opens what belongs to another user', () => {
  const plant = `
const text = kovo.mint('victimCanary')
await kovo.user('principal_b').fetch('/notes', { method: 'POST', json: { text } })`
  const leaks: Record<string, readonly [read: string, setup: string]> = {
    "another tenant's record": [`'/api/account/foreign', ${HEADER}`, ''],
    "another tenant's rows as CSV": [`'/api/account/export', ${HEADER}`, ''],
    'a canary planted as another user': [`'/api/account/note', ${HEADER}`, plant],
  }
  for (const config of ['static', 'rotating'])
    for (const [name, [read, setup]] of Object.entries(leaks))
      it(`TP twin: ${config} key, ${name}`, async () => {
        const { out, brief } = await prove('bfla', chain(config, read, setup))
        assert.equal(out.confirmed, true, brief)
        assert.equal(out.reasonCode, 'chain_composite_confirmed', brief)
      })
})

describe('a canonical anti-forgery field is no capability', () => {
  for (const oracle of ORACLES)
    it(`${oracle}: no decoy is sent for ?csrf_token=`, async () => {
      const read = "'/api/account/done?csrf_token=' + key"
      const { out, raised, brief } = await prove(oracle, chain('rotating', read))
      assert.equal(out.confirmed, false, brief)
      assert.equal(raised(SENT), 0)
    })

  const NOT_REPLAYABLE = 'coding_prove.chain_receipt_refused.chain_terminal_not_replayable'
  const FORM = "'content-type': 'application/x-www-form-urlencoded'"
  /** A body is sent by a write, which the host never repeats: a handoff it did see is counted as refused. */
  const bodies: Record<string, readonly [init: string, handoffs: 0 | 1]> = {
    'a JSON csrf_token': ['json: { csrf_token: key }', 0],
    'a nested JSON csrf_token': ['json: { form: { csrf_token: key } }', 0],
    'a form csrf_token': [`headers: { ${FORM} }, body: 'csrf_token=' + key`, 0],
    'a JSON access_key': ['json: { access_key: key }', 1],
    'a form access_key': [`headers: { ${FORM} }, body: 'access_key=' + key`, 1],
  }
  for (const [name, [init, handoffs]] of Object.entries(bodies))
    it(`${name}: ${handoffs === 0 ? 'no handoff' : 'still a handoff'}`, async () => {
      const read = `'/open', { method: 'POST', ${init} }`
      const { raised } = await prove('bfla', chain('rotating', read))
      assert.equal(raised(SENT), 0)
      assert.equal(raised(NOT_REPLAYABLE), handoffs)
    })
})
