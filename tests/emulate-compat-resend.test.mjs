/**
 * The lab's Resend fake (`packages/cli/assets/emulate-compat/resend/`, `services/resend.mjs`) over loopback HTTP, wired to
 * the lab's real mail catcher service: accepted mail is read back the way `kovo lab mail` reads it, and refusals carry
 * the errors Resend documents (https://resend.com/docs/api-reference/errors). No Docker, no network.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { serviceHosts } from '../packages/cli/assets/emulate-compat/https-front.mjs'
import { loadFixes } from '../packages/cli/assets/emulate-compat/layer.mjs'
import { createProxy } from '../packages/cli/assets/emulate-compat/proxy.mjs'
import { resendFix } from '../packages/cli/assets/emulate-compat/services/resend.mjs'
import { LAB_EXT_PIPES } from '../packages/cli/src/lab-ext.mjs'
import * as vendors from '../packages/cli/src/lab-vendors.mjs'
import { startLabExtService } from '../src/server/runtime/lab/lab-ext-service.ts'
import { readLabMail } from '../src/server/runtime/lab/lab-mail.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { labExtFolder, PROJECT_ID } from './helpers/lab-idp-lab.ts'

const KEY = 're_kovofake0123456789abcdef'
const DAY_MS = 24 * 60 * 60 * 1000
const INVITE = {
  from: 'App A <invites@app-a.test>',
  to: 'ada@app-a.test',
  subject: 'Join app-a',
  html: '<p>Hi, <a href="https://app-a.test/invite?t=1&amp;u=2">join</a></p>',
}

/** The Resend fake behind the layer's proxy, handing mail to a real catcher service. */
async function startLab(t) {
  const { dataDir, dir, remove } = await labExtFolder()
  const problems = []
  const service = await startLabExtService({
    dir,
    config: { signIn: null },
    tls: null,
    pipes: LAB_EXT_PIPES.map(({ socket }) => ({ socket, port: 0 })),
    bind: '127.0.0.1',
    nowMs: Date.now,
    onFailure: err => problems.push(err),
    onSaveError: err => problems.push(err),
  })
  let open = true
  /** Stops the catcher, which saves its records. */
  const stopCatcher = async () => {
    if (open) await service.close()
    open = false
  }
  t.after(async () => {
    await stopCatcher()
    remove()
    assert.deepEqual(problems, [])
  })
  let now = Date.now()
  const smtp = service.ports[LAB_EXT_PIPES.findIndex(pipe => pipe.port === 2525)]
  const mailCatcher = { host: '127.0.0.1', port: smtp }
  const fixes = [resendFix({ key: KEY, mailCatcher, now: () => now })]
  // Port 1 stands for Emulate: a request that reached it would answer 502.
  const { port } = await listenDisposable(
    t,
    createProxy({ service: 'resend', upstreamPort: 1, fixes, log: () => {} }),
  )
  const ask = async (path, { method = 'POST', body = null, headers = {} } = {}) => {
    const answer = await fetch(`http://127.0.0.1:${port}${path}`, {
      method,
      headers: { authorization: `Bearer ${KEY}`, 'content-type': 'application/json', ...headers },
      body: body === null || typeof body === 'string' ? body : JSON.stringify(body),
    })
    return { status: answer.status, json: await answer.json() }
  }
  /** What `kovo lab mail` reads, after the catcher saved everything. */
  const mail = async ({ to = null, latest = false } = {}) => {
    await stopCatcher()
    return readLabMail({ dataDir, projectId: PROJECT_ID, to, latest })
  }
  return { ask, mail, stopCatcher, advance: ms => (now += ms), port }
}

const ID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/

test('a single email answers with an id and is listed by kovo lab mail with its links', async t => {
  const lab = await startLab(t)
  const sent = await lab.ask('/emails', {
    body: {
      ...INVITE,
      cc: ['Bob <bob@app-a.test>'],
      bcc: 'audit@app-a.test',
      reply_to: 'help@app-a.test',
      headers: { 'X-Entity-Ref-ID': '7' },
      tags: [{ name: 'kind', value: 'invite' }],
    },
  })
  assert.equal(sent.status, 200, JSON.stringify(sent.json))
  assert.deepEqual(Object.keys(sent.json), ['id'])
  assert.match(sent.json.id, ID)

  const listed = await lab.mail()
  assert.equal(listed.kind, 'listed')
  const [message, ...others] = listed.messages
  assert.deepEqual(others, [])
  assert.deepEqual(
    { ...message, id: 0, receivedAt: '' },
    {
      id: 0,
      from: 'invites@app-a.test',
      to: ['ada@app-a.test', 'bob@app-a.test', 'audit@app-a.test'],
      subject: 'Join app-a',
      receivedAt: '',
      links: ['https://app-a.test/invite?t=1&u=2'],
    },
  )
  const latest = await lab.mail({ to: 'ada@app-a.test', latest: true })
  assert.equal(latest.body.type, 'text/html')
  assert.equal(latest.body.text.trimEnd(), INVITE.html)
})

test('text, non-ASCII subjects, dot lines and attachments arrive as written', async t => {
  const lab = await startLab(t)
  const subject = 'Willkommen bei der Prüfung — 你好 👋, hier ist dein persönlicher Anmeldecode'
  const text = 'Code: 123456\n.\n.. über https://app-a.test/login?code=123456\nEnde'
  const attachments = [
    { filename: 'terms.pdf', content: Buffer.from('%PDF').toString('base64') },
    {
      filename: 'logo.png',
      content: Buffer.from('png'),
      content_type: 'image/png',
      content_id: 'l',
    },
  ]
  const body = { ...INVITE, from: 'Größe <a@app-a.test>', subject, text, attachments }
  assert.equal((await lab.ask('/emails', { body })).status, 200)
  const { message, body: read } = await lab.mail({ latest: true })
  assert.equal(message.subject, subject)
  assert.equal(message.from, 'a@app-a.test')
  assert.equal(read.type, 'text/plain')
  assert.equal(read.text.replaceAll('\r\n', '\n').trimEnd(), text)
  assert.deepEqual(message.links, [
    'https://app-a.test/login?code=123456',
    'https://app-a.test/invite?t=1&u=2',
  ])
})

test('a batch answers one id per email in order; a bad email refuses it all unless permissive', async t => {
  const lab = await startLab(t)
  const mail = (to, extra = {}) => ({
    from: 'a@app-a.test',
    to: [to],
    subject: `for ${to}`,
    text: `https://app-a.test/i/${to}`,
    ...extra,
  })
  const sent = await lab.ask('/emails/batch', {
    body: [mail('ada@app-a.test'), mail('bob@app-b.test')],
  })
  assert.equal(sent.status, 200, JSON.stringify(sent.json))
  assert.deepEqual(Object.keys(sent.json), ['data'])
  assert.equal(sent.json.data.length, 2)
  for (const { id } of sent.json.data) assert.match(id, ID)

  const mixed = [
    mail('eve@app-b.test'),
    mail('not an address'),
    mail('x@app-a.test', { attachments: [{ content: 'eA==' }] }),
  ]
  const strict = await lab.ask('/emails/batch', { body: mixed })
  assert.deepEqual([strict.status, strict.json.name], [400, 'validation_error'])
  const headers = { 'x-batch-validation': 'permissive' }
  const permissive = await lab.ask('/emails/batch', { body: mixed, headers })
  assert.equal(permissive.status, 200)
  assert.equal(permissive.json.data.length, 1)
  assert.deepEqual(
    permissive.json.errors.map(e => e.index),
    [1, 2],
  )
  for (const body of [[], {}, Array(101).fill(mail('ada@app-a.test'))])
    assert.equal((await lab.ask('/emails/batch', { body })).status, 400)

  const all = await lab.mail()
  assert.deepEqual(
    all.messages.map(m => m.to[0]),
    ['eve@app-b.test', 'bob@app-b.test', 'ada@app-a.test'],
  )
  const { messages } = await lab.mail({ to: 'bob@app-b.test' })
  assert.deepEqual(
    messages.map(m => [m.subject, m.links]),
    [['for bob@app-b.test', ['https://app-a.test/i/bob@app-b.test']]],
  )
})

test('a missing, made-up or malformed key is refused with the documented errors, and nothing is sent', async t => {
  const lab = await startLab(t)
  const bare = await fetch(`http://127.0.0.1:${lab.port}/emails`, {
    method: 'POST',
    body: JSON.stringify(INVITE),
  })
  assert.equal(bare.status, 401)
  assert.deepEqual(await bare.json(), {
    statusCode: 401,
    name: 'missing_api_key',
    message: 'Missing API Key',
  })
  const refused = async (path, authorization, init = {}) => {
    const { status, json } = await lab.ask(path, {
      body: INVITE,
      ...init,
      headers: { authorization },
    })
    assert.deepEqual(json, {
      statusCode: status,
      name: 'validation_error',
      message: 'API key is invalid',
    })
    return status
  }
  assert.equal(await refused('/emails', 'Bearer re_madeup_0123456789'), 401)
  assert.equal(await refused('/emails/batch', `Bearer ${KEY}0`), 401)
  assert.equal(await refused('/domains', 'Bearer re_madeup', { method: 'GET', body: null }), 400)
  assert.equal(await refused('/emails', `Basic ${KEY}`), 400)
  assert.deepEqual((await lab.mail()).messages, [])
})

test('bad fields get Resend error names, unserved ones say so, and neither sends mail', async t => {
  const lab = await startLab(t)
  const { subject: _subject, html: _html, ...bare } = INVITE
  const cases = [
    ['{', 400, 'validation_error', /not valid JSON/],
    [bare, 422, 'missing_required_field', /missing .*: subject, html or text\./],
    [{ ...INVITE, to: 'nobody' }, 400, 'validation_error', /`to`/],
    [{ ...INVITE, to: 'a@app-a.test>\r\nRCPT TO:<b@app-b.test' }, 400, 'validation_error', /`to`/],
    [{ ...INVITE, to: Array(51).fill('a@app-a.test') }, 400, 'validation_error', /1 to 50/],
    [{ ...INVITE, headers: { 'X-A': 'b\r\nBcc: c' } }, 400, 'validation_error', /`headers`/],
    [{ ...INVITE, tags: [{ name: 'a b', value: 'c' }] }, 400, 'validation_error', /`tags`/],
    [
      { ...INVITE, attachments: [{ filename: 'a' }] },
      422,
      'invalid_attachment',
      /`content` or `path`/,
    ],
    [
      { ...INVITE, attachments: [{ path: 'https://app-a.test/a' }] },
      501,
      'application_error',
      /`path`/,
    ],
    [{ ...INVITE, scheduled_at: 'in 1 min' }, 501, 'application_error', /scheduled/],
    [{ ...INVITE, template: { id: 'welcome' } }, 501, 'application_error', /templates/],
  ]
  for (const [body, status, name, message] of cases) {
    const { status: got, json } = await lab.ask('/emails', { body })
    assert.deepEqual(
      [got, json.statusCode, json.name],
      [status, status, name],
      JSON.stringify(body),
    )
    assert.match(json.message, message)
  }
  const read = await lab.ask('/emails', { method: 'GET' })
  assert.deepEqual([read.status, read.json.name], [501, 'application_error'])
  assert.deepEqual((await lab.mail()).messages, [])
})

test('an idempotency key sends once a day and refuses another body', async t => {
  const lab = await startLab(t)
  const send = (key, body = INVITE) =>
    lab.ask('/emails', { body, headers: { 'idempotency-key': key } })
  const first = await send('invite/1')
  assert.equal(first.status, 200)
  assert.deepEqual(await send('invite/1'), first)
  const changed = await send('invite/1', { ...INVITE, subject: 'Other' })
  assert.deepEqual([changed.status, changed.json.name], [409, 'invalid_idempotent_request'])
  const long = await send('k'.repeat(257))
  assert.deepEqual([long.status, long.json.name], [400, 'invalid_idempotency_key'])
  const both = await Promise.all([send('invite/2'), send('invite/2')])
  assert.deepEqual(both.map(r => r.status).sort(), [200, 409])
  assert.equal(both.find(r => r.status === 409).json.name, 'concurrent_idempotent_requests')
  lab.advance(DAY_MS)
  assert.notEqual((await send('invite/1')).json.id, first.json.id)
  assert.equal((await lab.mail()).messages.length, 3)
})

test('mail the catcher does not take is never answered with an id', async t => {
  const lab = await startLab(t)
  await lab.stopCatcher()
  const headers = { 'idempotency-key': 'invite/1' }
  for (let i = 0; i < 2; i++) {
    const { status, json } = await lab.ask('/emails', { body: INVITE, headers })
    assert.deepEqual([status, json.name], [500, 'application_error'])
    assert.match(json.message, /could not hand the email to the lab's mail catcher/)
  }
})

test('the vendor entry routes api.resend.com and gives the lab one key, minted once', async t => {
  const spec = (await vendors.vendorCatalog()).get('resend')
  assert.deepEqual([spec.label, spec.hosts, spec.testKey], ['Resend', ['api.resend.com'], null])
  assert.deepEqual(
    spec.features.filter(f => f.fake === 'works').map(f => f.id),
    ['emails', 'emails_batch', 'attachments'],
  )
  assert.deepEqual([...(await serviceHosts(['resend'], {}))], [['api.resend.com', 'resend']])
  await assert.rejects(
    loadFixes(['resend'], {}, { env: {}, log: () => {}, fronted: [] }),
    /needs KOVO_RESEND_API_KEY/,
  )

  const repo = mkdtempSync(join(tmpdir(), 'kovo-resend-lab-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  mkdirSync(join(repo, '.kovo'))
  const manifest = { vendors: { resend: { uses: ['emails', 'emails_batch'] } } }
  writeFileSync(join(repo, '.kovo', 'lab.json'), JSON.stringify(manifest))
  const settled = await vendors.settleLabVendors(repo)
  assert.equal(settled.kind, 'settled')
  assert.equal(settled.vendors[0].use, 'fake')
  const env = readFileSync(join(repo, '.kovo', '.env'), 'utf8')
  assert.match(env, /^KOVO_RESEND_API_KEY=re_kovofake[0-9a-f]{40}\n$/)
  assert.ok(!JSON.stringify(settled).includes('re_kovofake'), 'no key in the report')
  await vendors.settleLabVendors(repo)
  assert.equal(readFileSync(join(repo, '.kovo', '.env'), 'utf8'), env)
})
