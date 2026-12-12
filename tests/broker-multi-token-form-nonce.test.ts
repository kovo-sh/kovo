/**
 * Same-`<form>` hidden-token custody for multi-token / single-use nonce forms.
 *
 * Failure class: a server-rendered POST form carries a session CSRF field AND sibling hidden inputs (a single-use
 * `nonce`, a routing `address`). The broker bound only the CSRF field, so every urlencoded submit lacked the nonce
 * and was rejected. The broker now binds every hidden `<input>` of the SAME rendered `<form>` (structurally — no
 * field-name list), keyed by the form's action path, and surfaces `broker.form_token_consumed` when a submit that
 * spent a render is REJECTED (an accepted submit surfaces nothing).
 *
 * Proven over a REAL `RequestBroker` against loopback twins:
 *   - two back-to-back GET form + POST cycles both succeed, each spending a fresh nonce;
 *   - a re-POST without re-GET replays a spent render (rejected) and the fact says so;
 *   - `csrfBind` off and a cross-origin POST carry NEITHER the CSRF field NOR the nonce (0-FP clean twin);
 *   - a script-supplied field (even empty) reaches the wire verbatim;
 *   - hidden inputs of another form / outside any form never ride along.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest } from '../src/server/boundary/transport/broker-types.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const CSRF = 'session-csrf-a1b2c3'
const FORM_PAGE = '/index.php?q=/modules/people/update.php'
const ACTION = '/modules/people/updateProcess.php'

type TwinScope = Parameters<typeof listenDisposable>[0]
type Submit = { status: number; params: URLSearchParams }

/** Form app: each render mints a single-use nonce; the action needs the session cookie, CSRF field and a live nonce. */
async function startFormTwin(t: TwinScope): Promise<{ origin: string; submits: Submit[] }> {
  const live = new Set<string>()
  const submits: Submit[] = []
  const handler = (req: IncomingMessage, res: ServerResponse): void => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => {
      if (!String(req.headers.cookie ?? '').includes('appsession=c1')) {
        res.writeHead(401).end()
        return
      }
      if (req.method === 'GET') {
        const nonce = randomBytes(8).toString('hex')
        live.add(nonce)
        res.writeHead(200, { 'content-type': 'text/html' })
        res.end(
          [
            '<html><body><input type="hidden" name="stray" value="outside-any-form">',
            '<form action="/search.php" method="get"><input type="hidden" name="q" value="people"></form>',
            `<form method="post" action="${ACTION}?id=7&amp;tab=1">`,
            `<input type="hidden" name="csrftoken" value="${CSRF}">`,
            `<input type="hidden" name="nonce" value="${nonce}">`,
            '<input type="hidden" name="address" value="/modules/people/update.php">',
            '<input type="hidden" name="draft" value="1" disabled>',
            '<input type="text" name="title" value="">',
            '</form></body></html>',
          ].join('\n'),
        )
        return
      }
      const params = new URLSearchParams(Buffer.concat(chunks).toString('utf8'))
      const nonce = params.get('nonce') ?? ''
      const ok = params.get('csrftoken') === CSRF && live.delete(nonce)
      submits.push({ status: ok ? 200 : 403, params })
      res.writeHead(ok ? 200 : 403, { 'content-type': 'text/plain' }).end(ok ? 'saved' : 'rejected')
    })
  }
  const listener = await listenDisposable(t, handler)
  return { origin: listener.origin, submits }
}

async function harness(t: TwinScope, runId: string) {
  const twin = await startFormTwin(t)
  const other = await startFormTwin(t)
  const persona = {
    id: 'p_staff',
    handle: 'staff',
    roleLabel: 'staff',
    tenantRef: 'org-a',
    privilege: 'owner',
    originAllowlist: [twin.origin, other.origin],
    canaryMarkers: [],
    authKind: 'cookie',
    headerName: 'Cookie',
    secret: 'appsession=c1',
  } as unknown as ResolvedPersona
  const grant = makeLabGrant(twin.origin, {
    tier: 3,
    personas: new Map([['staff', persona]]),
    canRead: o => o === twin.origin || o === other.origin,
  })
  const events: Array<{ kind: string; detail: Record<string, unknown> | undefined }> = []
  const storage = {
    event: (_run: string | null, kind: string, _msg: string, detail?: Record<string, unknown>) =>
      void events.push({ kind, detail }),
  }
  const broker = new RequestBroker({ rejectUnauthorized: false, storage: storage as never })
  const signal = new AbortController().signal
  const send = (extra: Partial<BrokerHttpRequest>) =>
    broker.executeHttp(
      {
        origin: twin.origin,
        method: 'GET',
        pathAndQuery: FORM_PAGE,
        headers: {},
        persona: 'staff',
        runId,
        assignmentId: `${runId}-a1`,
        scopeRevision: 1,
        csrfBind: true,
        ...extra,
      },
      grant,
      signal,
    )
  const getForm = async (): Promise<void> => {
    assert.equal((await send({})).status, 200, 'the form page renders')
  }
  const post = (body: string, extra: Partial<BrokerHttpRequest> = {}) =>
    send({
      method: 'POST',
      pathAndQuery: `${ACTION}?id=7`,
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body,
      ...extra,
    })
  const consumed = () => events.filter(e => e.kind === 'broker.form_token_consumed')
  return { twin, other, getForm, post, consumed }
}

test('multi-token form: back-to-back GET+POST cycles each spend a fresh nonce; a re-POST replays a spent render', async t => {
  const { twin, getForm, post, consumed } = await harness(t, 'run-form-nonce-cycles')
  await getForm()
  assert.equal((await post('title=first')).status, 200, 'first submit carries CSRF + nonce')
  await getForm()
  assert.equal((await post('title=second')).status, 200, 'the re-GET refreshed the nonce')
  const [first, second] = twin.submits
  assert.ok(first && second)
  assert.notEqual(first.params.get('nonce'), second.params.get('nonce'))
  for (const { params } of [first, second]) {
    assert.equal(params.get('address'), '/modules/people/update.php', 'same-form sibling attached')
    assert.equal(params.has('q') || params.has('stray') || params.has('draft'), false)
    assert.equal(params.getAll('csrftoken').length, 1)
  }
  assert.equal(
    (await post('title=third')).status,
    403,
    'a re-POST without re-GET replays the spent nonce',
  )
  // Only the REJECTED submit surfaces its spent render; the two accepted submits stay silent.
  const facts = consumed().map(e => e.detail)
  assert.equal(facts.length, 1)
  const [fact] = facts
  assert.equal(fact?.kind, 'form_token_consumed')
  assert.equal(fact?.action, `${twin.origin}${ACTION}`)
  assert.equal(fact?.csrfFieldName, 'csrftoken')
  assert.deepEqual(fact?.fieldNames, ['nonce', 'address'])
  assert.equal(fact?.replayedSpentRender, true)
  assert.equal(fact?.status, 403)
})

test('csrf omit and a cross-origin POST carry neither the CSRF field nor the nonce (0-FP clean twin)', async t => {
  const { twin, other, getForm, post, consumed } = await harness(t, 'run-form-nonce-omit')
  await getForm()
  assert.equal((await post('title=omit', { csrfBind: false })).status, 403)
  assert.equal((await post('title=cross', { origin: other.origin })).status, 403)
  const omitted = twin.submits[0]?.params
  const crossed = other.submits[0]?.params
  assert.ok(omitted && crossed)
  for (const params of [omitted, crossed]) {
    assert.equal(params.has('csrftoken'), false)
    assert.equal(params.has('nonce'), false)
    assert.equal(params.has('address'), false)
  }
  assert.equal(consumed().length, 0, 'no form render was spent')
})

test('script-supplied form fields reach the wire verbatim (even empty); only absent siblings are attached', async t => {
  const { twin, getForm, post, consumed } = await harness(t, 'run-form-nonce-script')
  await getForm()
  assert.equal((await post('title=x&nonce=script-nonce')).status, 403)
  await getForm()
  assert.equal((await post('title=y&nonce=&address=%2Fother')).status, 403)
  const [tampered, blanked] = twin.submits
  assert.ok(tampered && blanked)
  assert.deepEqual(tampered.params.getAll('nonce'), ['script-nonce'])
  assert.equal(tampered.params.get('csrftoken'), CSRF)
  assert.deepEqual(blanked.params.getAll('nonce'), [''])
  assert.deepEqual(blanked.params.getAll('address'), ['/other'])
  assert.deepEqual(
    consumed().map(e => e.detail?.fieldNames),
    [['address']],
    'only the first submit attached a sibling; the second left nothing absent',
  )
})
