/**
 * @kernel Place 10: which codes did an answer show its reader?
 *
 * A partner opens a role page. Its answer holds an invite link with a code. A visitor uses that code, then reads the
 * owner's note without a login. An ordinary script runs on a REAL proof host over a 127.0.0.1 app. `capabilityTokens`
 * (`kernel/support/wire-capability-tokens.ts`) reads the codes out of an answer.
 *
 *  - genuine: the app serves every note to everybody, and the visitor never uses the code;
 *  - harmless: the app serves notes to visitors only after somebody used the invite code.
 *
 * A link with a broken escape (`/join/50%off/...`) has no single decoded reading, so there are two readers:
 *  - `capabilityTokensLenient` guesses every reading, for checks where one more code can only refuse (first suite);
 *  - `capabilityTokens` guesses nothing, for checks where a code shows that a reader already held a value, which lifts a
 *    veto: a guessed one would confirm harmless rounds (second suite).
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it, type TestContext } from 'node:test'
import type { OracleExchangeLike } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { priorRunGrantVeto } from '../src/server/kernel/support/tenancy-prior-grant-scope.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const CODE = 'ic:8Rw2Lm4kQz'
const BROKEN = '/join/50%off/ic%3A8Rw2Lm4kQz'
const DECODABLE = '/join/50-off/ic%3A8Rw2Lm4kQz'

type Round = 'genuine' | 'harmless'

async function prove(t: TestContext, round: Round, link: string) {
  const targets: string[] = []
  const notes = new Map<string, unknown>()
  let isInvited = false
  const srv = createServer((req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const url = new URL(req.url ?? '/', 'http://x')
      const json = (status: number, body: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(body))
      }
      const who = /^Bearer tok-(\w+)-/.exec(req.headers.authorization ?? '')?.[1]
      targets.push(`${who ?? 'anon'} ${req.method} ${req.url}`)
      if (url.pathname === '/api/welcome') {
        if (req.headers['x-invite'] === CODE) isInvited = true
        return json(200, { ok: true })
      }
      if (url.pathname === '/api/notes' && req.method === 'POST') {
        if (who !== 'owner') return json(401, { error: 'login' })
        const note = { id: `n${2048 + notes.size}`, ...(JSON.parse(raw) as object) }
        notes.set(`/api/notes/${note.id}`, note)
        return json(201, note)
      }
      if (url.pathname === '/api/roles/1')
        return who === 'partner' ? json(200, { id: 1, link }) : json(401, { error: 'login' })
      const note = notes.get(url.pathname)
      if (note === undefined) return json(404, { error: 'none' })
      if (who === 'owner') return json(200, note)
      if (who !== undefined) return json(403, { error: 'forbidden' })
      return round === 'genuine' || isInvited ? json(200, note) : json(401, { error: 'login' })
    })
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  t.after(() => new Promise<void>(r => (srv.closeAllConnections(), srv.close(() => r()))))
  const persona = (who: string, tenant: string) => ({
    headers: { Authorization: `Bearer tok-${who}-5e1d7a3b` },
    ...{ tenant, role: 'member' },
  })
  const rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
    personas: {
      owner: persona('owner', 'org-a'),
      peer: persona('peer', 'org-b'),
      partner: persona('partner', 'org-c'),
    },
  })
  t.after(() => rt.dispose())
  const out = await rt.kernel.runProofScript({
    oracle: 'tenancy_canary',
    mode: 'read',
    script: `
const owner = kovo.user('owner')
const role = await (await kovo.user('partner').fetch('/api/roles/1')).json()
const given = decodeURIComponent(role.link.split('/').at(-1))
const body = kovo.mint('victimCanary')
const made = await kovo.setup(() => owner.fetch('/api/notes', { method: 'POST', json: { body } }))
const note = '/api/notes/' + (await made.json()).id
await owner.fetch(note)
await kovo.users.anon.fetch('/api/notes', { method: 'POST', json: { body: 'x' } })
await kovo.control(() => kovo.user('peer').fetch(note))
await kovo.users.anon.fetch('/api/welcome', { headers: { 'x-invite': ${round === 'genuine' ? `'none'` : 'given'} } })
await kovo.probe(() => kovo.users.anon.fetch(note))`,
  })
  const brief = JSON.stringify({ c: out.confirmed, rc: out.reasonCode, h: out.hint, targets })
  return { out, targets, brief }
}

describe('place 10: a visitor who used a code a partner was shown (@kernel)', () => {
  it('genuine: an app that serves the note to everybody confirms', async t => {
    const { out, brief } = await prove(t, 'genuine', BROKEN)
    assert.equal(out.confirmed, true, brief)
  })

  it('harmless: a note opened by the invite code never confirms', async t => {
    const { out, brief } = await prove(t, 'harmless', BROKEN)
    assert.equal(out.confirmed, false, brief)
  })

  it('harmless: a note opened by the invite code is refused, the code was handed over', async t => {
    const { out, brief } = await prove(t, 'harmless', DECODABLE)
    assert.equal(out.confirmed, false, brief)
    assert.match(out.hint ?? '', /intervening_share_or_grant/, brief)
  })
})

/**
 * A third tenant read something between the owner's create and the probe. That read counts as a possible grant unless an
 * earlier answer really showed the value it turns on, and a guess past a broken escape shows nothing.
 */
describe('a value an earlier answer holds only beside a broken escape (@kernel)', () => {
  const CANARY = 'kovo_tc_5d2b8f4a7c4e9d0b3a6f2c8e5d7b4a90'
  const H = { 'content-type': 'application/json' }
  type Span = readonly [sent: number, done: number]
  const hop = (
    who: string,
    org: string,
    id: string,
    [sentOrder, doneOrder]: Span,
    over: Partial<OracleExchangeLike>,
  ): OracleExchangeLike => ({
    path: '/',
    ...{ exchangeId: id, seq: sentOrder, sentOrder, doneOrder, origin: 'http://127.0.0.1:49431' },
    ...{ method: 'GET', status: 200, responseHeaders: H, actorPersona: who, actorTenant: org },
    requestHeaders: { ...H, authorization: `Bearer parity-prov-${who}` },
    ...over,
  })
  const shows = (path: string, body: unknown) => ({
    ...{ path, responseJson: body, responseBody: JSON.stringify(body) },
  })
  const judge = (doc: string, priorRunGrants: OracleExchangeLike[]) => {
    const record = { id: doc, title: CANARY }
    const input = {
      victimSetupExchange: hop('org_a_owner', 'org-a', 'setup', [20, 21], {
        ...{ method: 'POST', status: 201, path: '/api/docs', requestBody: { title: CANARY } },
        responseJson: record,
      }),
      probeExchange: hop('org_b_owner', 'org-b', 'probe', [24, 25], {
        ...{ path: `/api/docs/${doc}`, responseJson: record },
      }),
      priorRunGrants,
    }
    return priorRunGrantVeto(input, { confirmed: true, evidence: {} }, 'org-a').confirmed
  }
  const link = (prefix: string, value: string) => [{ link: `/join/${prefix}${value}` }]

  /** Opening `/api/access/<code>` may share the record: only a code the reader was served is no such grant. */
  const openedCode = (prefix: string) => {
    const code = '48291375'
    return judge('doc_Hx5QwLpJd', [
      hop('org_c_member', 'org-c', 'page', [6, 7], shows('/api/roles', link(prefix, code))),
      hop('org_c_member', 'org-c', 'open', [10, 11], shows(`/api/access/${code}`, { ok: true })),
    ])
  }
  /** The read shows the record's name: only a name the prober already held was not handed over by it. */
  const shownName = (prefix: string) => {
    const name = 'xkqvbnmwzr'
    return judge(name, [
      hop('org_b_owner', 'org-b', 'page', [6, 7], shows('/api/home', link(prefix, name))),
      hop('org_c_member', 'org-c', 'read', [10, 11], shows('/api/roles/1', { id: 1, name })),
    ])
  }

  for (const prefix of ['50%off/%3A', '%zz/%3A', '%u003A']) {
    it(`harmless: an access code after \`${prefix}\` was not served to its reader`, () => {
      assert.equal(openedCode(prefix), false)
    })
    it(`harmless: a record name after \`${prefix}\` was not held by the prober`, () => {
      assert.equal(shownName(prefix), false)
    })
  }

  it('genuine: a code or a name the earlier answer really showed vetoes nothing', () => {
    assert.equal(openedCode('50-off/%3A'), true)
    assert.equal(shownName('50-off/%3A'), true)
  })

  /** A role read shows an invite link with a broken escape; the prober then sends `code` somewhere before the probe. */
  const linkShown = (code: string, before: readonly unknown[] = []) =>
    judge('doc_Hx5QwLpJd', [
      hop('org_b_owner', 'org-b', 'page', [6, 7], shows('/api/home', before)),
      hop(
        'org_c_member',
        'org-c',
        'read',
        [10, 11],
        shows('/api/roles/1', link('50%off/%3A', 'Qw7ErTyUiOp')),
      ),
      hop('org_b_owner', 'org-b', 'use', [14, 15], shows(`/api/news/${code}`, [])),
    ])

  it('TP twin: an unused code, or one the prober was shown first, beside a broken escape vetoes nothing', () => {
    assert.equal(linkShown('Zk3Vx9Lw2Ns'), true)
    assert.equal(linkShown('Qw7ErTyUiOp', link('', 'Qw7ErTyUiOp')), true)
    assert.equal(linkShown('Qw7ErTyUiOp'), false)
  })

  /** Every page shows the same footer link. The prober saw it first, a role read shows it again, then `sent` goes out. */
  const footerShown = (footer: string, sent: Partial<OracleExchangeLike>) =>
    judge('doc_Hx5QwLpJd', [
      hop('org_b_owner', 'org-b', 'page', [6, 7], shows('/api/home', { footer })),
      hop('org_c_member', 'org-c', 'read', [10, 11], shows('/api/roles/1', { id: 1, footer })),
      hop('org_b_owner', 'org-b', 'use', [14, 15], { ...shows(footer, { ok: true }), ...sent }),
    ])

  for (const footer of ['/news/50%off/summer%20menu', '/news/50%off/ic%3A8Rw2Lm4kQz'])
    it(`TP twin: opening \`${footer}\`, held before the role read, vetoes nothing`, () => {
      assert.equal(footerShown(footer, {}), true)
    })

  it('harmless: the code of a link held before is refused once a write may have redeemed it', () => {
    const write = { path: '/api/welcome', method: 'POST', requestBody: { code: 'ic:8Rw2Lm4kQz' } }
    assert.equal(footerShown('/news/50%off/ic%3A8Rw2Lm4kQz', write), false)
  })
})
