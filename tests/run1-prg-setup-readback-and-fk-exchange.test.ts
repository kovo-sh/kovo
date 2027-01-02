/**
 * Rung-1 guard (<5s): the first rejection of a round whose owner setup did not bind names the exact missing hop, read
 * from the round's recorded exchanges, and a round that follows the hint gets past it:
 *   - `setup_prg_readback_missing`: no readback ran, or which one ran and why it proved nothing;
 *   - `missing_victim_setup_exchange` (derived copy, foreign-key write): a redirect create without a readback, an
 *     unmarked owner answer, or a marked setup and the one owner check it failed.
 * Reason codes stay fail closed: no row here binds a create the host could not bind before.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import { planDerivedCopySettlement } from '../src/server/verify/coding-prove/prove-derived-copy-plan.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { missingOwnerCanaryDiagnostic } from '../src/server/verify/coding-prove/prove-missing-owner-diagnostic.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { planSecondaryFkSettlement } from '../src/server/verify/coding-prove/prove-secondary-fk-settlement.ts'
import type { ProveCanaryMint } from '../src/server/verify/coding-prove/support/prove-exchange-custody-leaves.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const CANARY = 'kovo_tc_1'
const ID = 'proj_7f3a91c2d4'
const seeds = (): ProveCanaryMint[] => [{ handle: 'h1', kind: 'victimCanary', plaintext: CANARY }]

const A = { actorPersona: 'org_a', actorTenant: 'tenant-a', credentialFingerprint: 'fp-a' }
const B = { actorPersona: 'org_b', actorTenant: 'tenant-b', credentialFingerprint: 'fp-b' }

/** One recorded exchange; the owner is `org_b`, and `seq` names it. */
const ex = (seq: number, over: Partial<RecordedProveExchange> = {}): RecordedProveExchange => ({
  exchangeId: `x${seq}`,
  seq,
  origin: 'http://o',
  method: 'GET',
  path: `/notes/${ID}`,
  pathAndQuery: over.path ?? `/notes/${ID}`,
  query: {},
  rawRequestUrl: over.path ?? `/notes/${ID}`,
  rawRequestHeaders: {},
  rawRequestBody: undefined,
  requestHeaders: {},
  requestBody: undefined,
  requestJson: undefined,
  status: 200,
  responseHeaders: {},
  responseBody: over.responseJson === undefined ? '' : JSON.stringify(over.responseJson),
  responseJson: undefined,
  actorRole: null,
  ...B,
  usedHandles: [],
  ...over,
})

const redirectCreate = (seq: number, over: Partial<RecordedProveExchange> = {}) =>
  ex(seq, {
    method: 'POST',
    path: '/notes',
    status: 303,
    responseHeaders: { location: `/notes/${ID}` },
    headerCustody: { locationCount: 1, headerTruncated: false },
    roleTag: 'victimSetup',
    usedHandles: ['h1'],
    ...over,
  })

/** The same create outside `kovo.setup`: it fills no slot. */
function unmarkedRedirectCreate(seq: number): RecordedProveExchange {
  const { roleTag: _marked, ...create } = redirectCreate(seq)
  return create
}

describe('setup_prg_readback_missing names what was read back', () => {
  const shows = { responseBody: `<p>${CANARY}</p>` }
  const rows: ReadonlyArray<readonly [string, readonly RecordedProveExchange[], RegExp]> = [
    ['no readback', [], /: after #1, no owner read ran; GET its Location/],
    [
      'only the probe read it',
      [ex(2, { ...A, ...shows, roleTag: 'probe' })],
      /after #1, no owner read ran/,
    ],
    [
      'a readback without the canary',
      [ex(2)],
      /after #1, the owner read #2 \[-\] HTTP 200 did not return the canary/,
    ],
    [
      'a refused readback',
      [ex(2, { status: 404 })],
      /after #1, the owner read #2 \[-\] HTTP 404 was not answered with a 2xx/,
    ],
    [
      'a readback by another persona',
      [ex(2, { ...A, ...shows })],
      /after #1, no owner read ran \(#2 \[-\] HTTP 200 read as org_a, not on the owner session/,
    ],
    [
      'the one-shot flash slot',
      [ex(2, shows)],
      /#2 \[-\] HTTP 200 returned the canary, but as the owner's first request after the redirect; read it once more/,
    ],
    [
      'a later read that sent the canary itself',
      [ex(2), ex(3, { ...shows, pathAndQuery: `/notes?q=${CANARY}` })],
      /#3 \[-\] HTTP 200 returned the canary, but that request, or an earlier one by another user, also sent/,
    ],
  ]
  for (const [name, reads, gap] of rows)
    it(name, () => {
      const out = missingOwnerCanaryDiagnostic(seeds(), [redirectCreate(1), ...reads], 'read')
      assert.equal(out.reasonCode, 'setup_prg_readback_missing')
      assert.ok(out.hint.startsWith('setup_prg_readback_missing: #1 [victimSetup] HTTP 303: '))
      assert.match(out.hint, gap)
      assert.match(out.hint, /plant -> owner readback -> probe/)
      assert.ok(!out.hint.includes(CANARY) && !out.hint.includes(ID), out.hint)
    })

  it('states the gap of each redirect create', () => {
    const { hint } = missingOwnerCanaryDiagnostic(
      seeds(),
      [redirectCreate(1), ex(2, { status: 404 }), redirectCreate(3)],
      'read',
    )
    assert.match(hint, /after #1, the owner read #2 .* HTTP 404 .*; after #3, no owner read ran/)
  })
})

const reject = (out: object): { readonly reasonCode: string; readonly hint: string } => {
  assert.ok('reasonCode' in out && 'hint' in out, JSON.stringify(out))
  return { reasonCode: String(out.reasonCode), hint: String(out.hint) }
}

describe('derived copy: an unbound owner seed', () => {
  const probe = ex(5, { ...A, method: 'POST', path: `/notes/${ID}/clone`, roleTag: 'probe' })
  const plan = (exchanges: readonly RecordedProveExchange[]) =>
    planDerivedCopySettlement({ exchanges, canaries: seeds() })

  it('no create at all asks for the create', () => {
    const out = reject(plan([probe]))
    assert.equal(out.reasonCode, 'missing_victim_canary')
    assert.match(out.hint, /^Seed O_b as principal_b/)
  })

  it('a refused create is named', () => {
    const out = reject(plan([redirectCreate(1, { status: 422, responseHeaders: {} }), probe]))
    assert.equal(out.reasonCode, 'missing_victim_canary')
    assert.match(
      out.hint,
      /was sent at #1 \[victimSetup\] HTTP 422, but none of these is an accepted/,
    )
  })

  it('a redirect create names its step and the missing readback, marked or not', () => {
    for (const create of [redirectCreate(1), unmarkedRedirectCreate(1)]) {
      const out = reject(plan([create, probe]))
      assert.equal(out.reasonCode, 'missing_victim_setup_exchange')
      assert.match(out.hint, /#1 \[(victimSetup|-)\] HTTP 303\) answered with a redirect/)
      assert.match(out.hint, /after #1, no owner read ran/)
    }
  })

  it('the readback the hint asks for binds the create', () => {
    const shown = { responseBody: CANARY }
    const after = ex(6, { ...A, roleTag: 'afterRead' })
    const out = plan([redirectCreate(1), ex(2, shown), ex(3, shown), probe, after])
    assert.ok('probe' in out, JSON.stringify(out))
    assert.equal(out.owner.exchangeId, 'x1')
  })
})

describe('foreign-key write: the setup that is no owner exchange', () => {
  const probe = ex(9, {
    ...A,
    method: 'POST',
    path: '/tasks',
    roleTag: 'probe',
    requestJson: { note_id: ID },
  })
  const plan = (exchanges: readonly RecordedProveExchange[]) =>
    planSecondaryFkSettlement({
      exchanges: [...exchanges, probe],
      adopted: [],
      fkLeafPath: ['note_id'],
    })
  const create = (over: Partial<RecordedProveExchange> = {}) =>
    ex(1, { method: 'POST', path: '/notes', status: 201, responseJson: { id: ID }, ...over })
  const marked = { roleTag: 'victimSetup' }
  const unmarkedRedirect = unmarkedRedirectCreate(1)

  const rows: ReadonlyArray<readonly [string, readonly RecordedProveExchange[], RegExp]> = [
    ['nothing recorded', [], /^No request is marked as the setup, and no owner response/],
    [
      'an unmarked owner answer returned the id',
      [create()],
      /^#1 \[-\] HTTP 201 \(as org_b\) returned the id, but no request is marked/,
    ],
    [
      "the prober's own answer is never offered as the setup",
      [create(A)],
      /^No request is marked as the setup, and no owner response/,
    ],
    [
      'an unmarked redirect create',
      [unmarkedRedirect],
      /^No request is marked as the setup\. The create #1 \[-\] HTTP 303 answered with a redirect/,
    ],
    [
      'a marked redirect create, nothing read back',
      [redirectCreate(1)],
      /#1 \[victimSetup\] HTTP 303 answered with a redirect.*no owner read ran between it and the probe/,
    ],
    [
      'a marked redirect create, readback refused',
      [redirectCreate(1), ex(2, { status: 404 })],
      /the owner read #2 \[-\] HTTP 404 was not answered with a 2xx/,
    ],
    [
      'a marked redirect create, readback unmarked',
      [redirectCreate(1), ex(2, { responseJson: { id: ID } })],
      /the owner read #2 \[-\] HTTP 200 is not marked as the setup/,
    ],
    [
      'a refused setup',
      [create({ ...marked, status: 422 })],
      /^The setup #1 \[victimSetup\] HTTP 422 was not answered with a 2xx/,
    ],
    [
      'a setup sent without a login',
      [
        create({
          ...marked,
          actorPersona: 'anonymous',
          actorTenant: null,
          credentialFingerprint: null,
        }),
      ],
      /^The setup #1 \[victimSetup\] HTTP 201 was sent without a login \(as anonymous\)/,
    ],
    [
      'an owner with no tenant',
      [create({ ...marked, actorTenant: null })],
      /\(as org_b\) and the probe \(as org_a\) are no owner \/ other-tenant pair: two named/,
    ],
  ]
  for (const [name, exchanges, hint] of rows)
    it(name, () => {
      const out = reject(plan(exchanges))
      assert.equal(out.reasonCode, 'missing_victim_setup_exchange')
      assert.match(out.hint, hint)
      assert.match(out.hint, /kovo\.(setup\(|control\('victimSetup')/)
      assert.ok(!out.hint.includes(ID), out.hint)
    })

  it("a setup by the probe's own user keeps its own code", () => {
    assert.equal(
      reject(plan([create({ ...marked, ...A })])).reasonCode,
      'same_tenant_non_peer_probe',
    )
  })

  it('a marked owner create, or the marked readback the hint asks for, binds', () => {
    const readback = ex(2, { ...marked, responseJson: { id: ID } })
    for (const [exchanges, owner] of [
      [[create(marked)], 'x1'],
      [[redirectCreate(1), readback], 'x2'],
      [[unmarkedRedirect, readback], 'x2'],
    ] as const) {
      const out = plan(exchanges)
      assert.ok('probe' in out, JSON.stringify(out))
      assert.equal(out.owner.exchangeId, owner)
    }
  })
})

/** Notes app whose form create answers 303: `clone` and `/tasks` check the note's tenant only on the clean twin. */
async function startNotesApp(t: TestContext, clean: boolean): Promise<string> {
  const TENANTS: Readonly<Record<string, string>> = { 'tok-a': 'tenant-a', 'tok-b': 'tenant-b' }
  const notes = new Map<string, { id: string; tenant: string; body: string; tasks: unknown[] }>()
  const json = (res: ServerResponse, status: number, value: unknown, headers = {}) => {
    res.writeHead(status, { 'content-type': 'application/json', ...headers })
    res.end(JSON.stringify(value))
  }
  const handle = (req: IncomingMessage, res: ServerResponse, raw: string): void => {
    const tenant = TENANTS[String(req.headers['x-session'] ?? '')]
    if (!tenant) return json(res, 401, { error: 'unauthorized' })
    const [, root, id = '', action] = (req.url ?? '/').split('/')
    const body = JSON.parse(raw || '{}') as { body?: string; note_id?: string; title?: string }
    const add = (text: string) => {
      const note = { id: randomUUID(), tenant, body: text, tasks: [] }
      notes.set(note.id, note)
      return note
    }
    if (root === 'notes' && req.method === 'POST' && !action)
      return json(res, 303, {}, { location: `/notes/${add(String(body.body)).id}` })
    const note = notes.get(root === 'tasks' ? String(body.note_id) : id)
    if (!note) return json(res, 404, { error: 'not_found' })
    const isOpen = !clean && req.method === 'POST'
    if (note.tenant !== tenant && !isOpen) return json(res, 403, { error: 'forbidden' })
    if (action === 'clone') return json(res, 201, { id: add(note.body).id })
    if (root === 'tasks') {
      const task = { id: randomUUID(), note_id: note.id, title: body.title }
      note.tasks.push(task)
      return json(res, 201, task)
    }
    return json(res, 200, note)
  }
  const srv = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => handle(req, res, Buffer.concat(chunks).toString('utf8')))
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  t.after(() => {
    srv.closeAllConnections()
    srv.close()
  })
  const addr = srv.address()
  assert.ok(addr && typeof addr !== 'string')
  return `http://127.0.0.1:${addr.port}`
}

async function prove(
  t: TestContext,
  clean: boolean,
  mode: 'secondary_fk_write' | 'derived_copy',
  script: string,
) {
  const TOKENS: Readonly<Record<string, string>> = { org_a: 'tok-a', org_b: 'tok-b' }
  const persona = (id: string, tenant: string) => ({
    ...{ id, tenant, role: 'member', authenticated: true, routingHeaders: {} },
  })
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: `run1-prg-${randomUUID()}`,
    targetOrigin: await startNotesApp(t, clean),
    personas: attestedPersonas([persona('org_a', 'tenant-a'), persona('org_b', 'tenant-b')]),
    send: async (id, req, signal) => {
      const token = TOKENS[id]
      const res = await fetch(req.url, {
        method: req.method ?? 'GET',
        headers: { ...(req.headers ?? {}), ...(token ? { 'x-session': token } : {}) },
        ...(req.body !== undefined ? { body: req.body } : {}),
        redirect: 'manual',
        signal,
      })
      const headers = Object.fromEntries(res.headers.entries())
      return { status: res.status, headers, body: await res.text() }
    },
  })
  const out = await host.runProofScript({ oracle: 'tenancy_canary', mode, script })
  assert.equal(out.confirmed, false, JSON.stringify(out))
  return { reasonCode: out.reasonCode, hint: String(out.hint) }
}

/** The owner's redirect create, then `readback`, then the probe. */
const fkScript = (readback: string) => `
  const m = kovo.mint('mutationCanary');
  const c = kovo.mint('victimCanary');
  const owner = kovo.user('org_b');
  const made = await kovo.setup(() => owner.fetch('/notes', { method: 'POST', json: { body: c } }));
  const at = made.headers.get('location');
  ${readback}
  await kovo.probe(
    () => kovo.user('org_a').fetch('/tasks', { method: 'POST', json: { title: m, note_id: at.split('/')[2] } }),
    { observe: () => owner.fetch(at), params: { fkLeafPath: '/note_id' } },
  );
`
const copyScript = (readback: string) => `
  const c = kovo.mint('victimCanary');
  const owner = kovo.user('org_b');
  const made = await kovo.setup(() => owner.fetch('/notes', { method: 'POST', json: { body: c } }));
  const at = made.headers.get('location');
  ${readback}
  await kovo.control(() => kovo.user('org_a').fetch(at));
  const { probe } = await kovo.probe(() => kovo.user('org_a').fetch(at + '/clone', { method: 'POST', json: {} }));
  const copy = probe.status === 201 ? (await probe.json()).id : 'none';
  await kovo.control('afterRead', () => kovo.user('org_a').fetch('/notes/' + copy));
`

describe('loopback: a round that follows the first rejection gets past it', () => {
  const rows = [
    {
      mode: 'secondary_fk_write',
      script: fkScript,
      gap: /HTTP 303 answered with a redirect.*the owner read #2 \[beforeRead\] HTTP 200 is not marked/,
      follow: "await kovo.control('victimSetup', () => owner.fetch(at));",
    },
    {
      mode: 'derived_copy',
      script: copyScript,
      gap: /HTTP 303\) answered with a redirect.*no owner read ran/,
      follow: 'await owner.fetch(at); await owner.fetch(at);',
    },
  ] as const
  for (const { mode, script, gap, follow } of rows)
    for (const clean of [false, true])
      it(`${mode}, ${clean ? 'clean' : 'vulnerable'} twin`, async t => {
        const first = await prove(t, clean, mode, script(''))
        assert.equal(first.reasonCode, 'missing_victim_setup_exchange', first.hint)
        assert.match(first.hint, gap)
        const next = await prove(t, clean, mode, script(follow))
        if (clean) assert.notEqual(next.reasonCode, 'effect_policy_open', next.hint)
        else assert.equal(next.reasonCode, 'effect_policy_open', next.hint)
        assert.notEqual(next.reasonCode, 'missing_victim_setup_exchange', next.hint)
      })
})
