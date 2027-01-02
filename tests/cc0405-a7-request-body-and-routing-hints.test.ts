/**
 * Rung-1 guard (<5s) for the closed request-body reading, the followed-redirect hop and three routing hints:
 *   a) a recorded body reads as `empty | decoded | opaque_binary | unobserved`, and a mass-assignment arm names which;
 *   b) `derived_copy` takes one followed redirect chain as one hop; any gap, other actor or other target stays ambiguous;
 *   c) a changed mint handle gets a format hint, never the read-only pivot;
 *   d) an `identity_binding` round with an anonymous caller is rerouted in words only; a signed-in one is not;
 *   e) a file read that also snapshots the drop dir is a read only beside a `baseline` arm, and its note says so.
 * Each part pairs the accepted case with its clean twin. Loopback parts run the real broker, prove host and kernel.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import * as fileBoundary from '../src/server/verify/coding-prove/oracles/file_boundary.route.ts'
import {
  bodyFormatOf,
  requestBodyViewOf,
  requestJsonOf,
} from '../src/server/verify/coding-prove/prove-csrf-request-view.ts'
import { planDerivedCopySettlement } from '../src/server/verify/coding-prove/prove-derived-copy-plan.ts'
import { missingOwnerCanaryDiagnostic } from '../src/server/verify/coding-prove/prove-missing-owner-diagnostic.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { SealedRoundFacts } from '../src/server/verify/coding-prove/prove-sealed-round-facts.ts'
import type { ProveCanaryMint } from '../src/server/verify/coding-prove/support/prove-exchange-custody-leaves.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const PERSONAS = {
  org_a: { headers: { authorization: 'Bearer tok-a' }, tenant: 'tenant-a', role: 'member' },
  org_b: { headers: { authorization: 'Bearer tok-b' }, tenant: 'tenant-b', role: 'member' },
}
const callerOf = (req: IncomingMessage): string | null =>
  Object.entries(PERSONAS).find(
    ([, p]) => p.headers.authorization === req.headers.authorization,
  )?.[0] ?? null

const json = (res: ServerResponse, status: number, value: unknown): void => {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(value))
}

async function loopback(
  t: TestContext,
  handle: (req: IncomingMessage, res: ServerResponse, body: string) => void,
) {
  const app = await listenDisposable(t, (req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => handle(req, res, raw))
  })
  const rt = await createSeamScanRuntime({ target: app.origin, personas: PERSONAS })
  t.after(() => rt.dispose())
  return rt
}

describe('a) request body reading', () => {
  const FORM = 'application/x-www-form-urlencoded'
  const read = (requestBody: string | undefined, requestHeaders: Record<string, string> = {}) =>
    requestBodyViewOf({ requestBody, requestJson: undefined, requestHeaders })
  const digest = `[binary sha256:${'a'.repeat(64)} bytes:9]`

  it('tells no body, a readable one, an unreadable one and an unrecorded one apart', () => {
    assert.deepEqual(read(undefined), { kind: 'empty' })
    assert.deepEqual(read('', { 'Content-Length': '0' }), { kind: 'empty' })
    const form = read('role=admin', { 'content-type': FORM })
    assert.ok(form.kind === 'decoded' && form.body.format === 'form')
    assert.deepEqual(form.body.pairs, [['role', 'admin']])
    assert.deepEqual(read('role=admin', { 'content-type': 'text/plain' }), {
      kind: 'opaque_binary',
    })
    for (const unread of [
      read('', { 'Content-Length': '12' }),
      read(undefined, { 'transfer-encoding': 'chunked' }),
      read(digest, { 'content-type': 'application/octet-stream' }),
    ])
      assert.deepEqual(unread, { kind: 'unobserved' })
  })

  it('a digest spelled inside a readable body keeps the body readable', () => {
    const reading = read(JSON.stringify({ file: digest, role: 'admin' }))
    assert.ok(reading.kind === 'decoded')
    assert.deepEqual(reading.body.folded, { file: digest, role: 'admin' })
  })

  it('two unread bodies never compare as one format, and neither yields fields', () => {
    assert.equal(bodyFormatOf(read('x')), null)
    assert.equal(bodyFormatOf(read('', { 'content-length': '3' })), null)
    assert.equal(bodyFormatOf(read('')), 'empty')
    assert.equal(
      requestJsonOf({ requestBody: 'x', requestJson: undefined, requestHeaders: {} }),
      undefined,
    )
  })

  it('a mass-assignment arm names an empty and an unreadable body; readable twins settle', async t => {
    const users = new Map<string, Record<string, unknown>>()
    const rt = await loopback(t, (req, res, raw) => {
      const path = req.url ?? '/'
      if (req.method === 'POST') users.delete(path.replace('/reset', '/me'))
      const user = users.get(path) ?? { bio: 'old', polluted: 'no' }
      if (req.method === 'PATCH' && raw.startsWith('{')) {
        const body = JSON.parse(raw) as Record<string, unknown>
        if (typeof body['bio'] === 'string') user['bio'] = body['bio']
        const proto = Object.getOwnPropertyDescriptor(body, '__proto__')?.value as
          | object
          | undefined
        if (path.startsWith('/vuln') && proto) Object.assign(user, proto)
      }
      if (req.method !== 'POST') users.set(path, user)
      json(res, 200, user)
    })
    const prove = (app: string, init: string) => {
      const me = `kovo.user('org_a').fetch('/${app}/me'`
      return rt.kernel.runProofScript({
        oracle: 'authority_twin_mass_assign',
        args: {
          restrictedWritePath: ['__proto__', 'polluted'],
          restrictedReadPath: 'polluted',
          benignFieldPath: 'bio',
        },
        script: [
          `await kovo.user('org_a').fetch('/${app}/reset', { method: 'POST', json: {} })`,
          `await kovo.control('beforeRead', () => ${me}))`,
          `await kovo.control('benignControl', () => ${me}, { method: 'PATCH', json: { bio: 'b2' } }))`,
          `await kovo.control('twinRead', () => ${me}))`,
          `await kovo.probe(() => ${me}, { method: 'PATCH', ${init} }))`,
          `await kovo.control('afterRead', () => ${me}))`,
        ].join('\n'),
      })
    }
    const fields = `json: JSON.parse('{"__proto__":{"polluted":"kovo-pp-5c1d"}}')`
    const vuln = await prove('vuln', fields)
    assert.equal(vuln.confirmed, true, `${vuln.reasonCode} ${vuln.hint}`)
    const clean = await prove('clean', fields)
    assert.equal(clean.confirmed, false)
    for (const [init, said] of [
      [`headers: { 'content-type': 'text/plain' }, body: 'polluted'`, /not decodable JSON \/ form/],
      ['', /the request sent no body/],
    ] as const) {
      const out = await prove('vuln', init)
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, 'protocol_state_param_malformed', out.hint ?? '')
      assert.match(out.hint ?? '', said)
    }
  })
})

const CANARY = 'kovo_tc_5e8a1c3f9b7d4206a1e3c5b7d9f02468'
const SEED: ProveCanaryMint[] = [{ handle: 'h-seed', kind: 'victimCanary', plaintext: CANARY }]
const ex = (seq: number, over: Partial<RecordedProveExchange>): RecordedProveExchange => {
  const path = over.pathAndQuery ?? '/docs'
  return {
    exchangeId: `x${seq}`,
    seq,
    origin: 'http://127.0.0.1:4452',
    method: 'GET',
    path,
    pathAndQuery: path,
    query: {},
    rawRequestUrl: path,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: {},
    responseBody: '',
    responseJson: undefined,
    actorPersona: 'org_a',
    actorTenant: 'tenant-a',
    actorRole: 'member',
    credentialFingerprint: `fp-${over.actorPersona ?? 'org_a'}`,
    usedHandles: [],
    ...over,
  }
}
const ORG_B = { actorPersona: 'org_b', actorTenant: 'tenant-b' } as const
const to = (status: number, location: string) => ({
  status,
  responseHeaders: { location },
  headerCustody: { locationCount: 1, headerTruncated: false },
})

describe('b) derived_copy: one followed redirect chain is one hop', () => {
  const seedHop = ex(1, {
    ...{ ...ORG_B, method: 'POST', status: 201, usedHandles: ['h-seed'] },
    requestBody: JSON.stringify({ body: CANARY }),
    requestJson: { body: CANARY },
    responseBody: JSON.stringify({ id: 'b1', body: CANARY }),
    responseJson: { id: 'b1', body: CANARY },
  })
  const clone = { roleTag: 'probe', method: 'POST', pathAndQuery: '/docs/b1/clone' } as const
  const probe = ex(2, { ...clone, status: 201 })
  const read = (seq: number, path: string, over: Partial<RecordedProveExchange> = {}) =>
    ex(seq, { roleTag: 'afterRead', pathAndQuery: path, ...over })
  const bound = (...hops: RecordedProveExchange[]) => {
    const plan = planDerivedCopySettlement({ exchanges: [seedHop, ...hops], canaries: SEED })
    return 'probe' in plan
      ? [plan.probe.exchangeId, plan.afterRead?.exchangeId]
      : `${plan.reasonCode}`
  }

  it('a write chain acts in its last write, a read chain in its final read', () => {
    const after = read(4, '/docs/a9')
    const landed = ex(3, { roleTag: 'probe', pathAndQuery: '/docs/a9' })
    assert.deepEqual(bound(ex(2, { ...clone, ...to(303, '/docs/a9') }), landed, after), [
      'x2',
      'x4',
    ])
    const moved = ex(3, { ...clone, pathAndQuery: '/v2/docs/b1/clone', status: 201 })
    const kept = ex(2, { ...clone, ...to(307, '/v2/docs/b1/clone') })
    assert.deepEqual(bound(kept, moved, after), ['x3', 'x4'])
    const chain = [read(3, '/docs/a9', to(302, '/docs/a9/view?p=1')), read(4, '/docs/a9/view?p=1')]
    assert.deepEqual(bound(probe, ...chain), ['x2', 'x4'])
  })

  it('anything but one unbroken chain stays ambiguous', () => {
    const first = read(3, '/docs/a9', to(302, '/docs/a9/view'))
    const last = read(5, '/docs/a9/view')
    const cases: Readonly<Record<string, readonly RecordedProveExchange[]>> = {
      'another request between': [first, ex(4, { pathAndQuery: '/me' }), last],
      'another actor between': [first, ex(4, { ...ORG_B, pathAndQuery: '/me' }), last],
      'another target': [first, read(5, '/docs/a8/view')],
      'another credential': [first, read(5, '/docs/a9/view', { credentialFingerprint: 'fp-x' })],
      'another method': [first, read(5, '/docs/a9/view', { method: 'DELETE' })],
      'no redirect': [read(3, '/docs/a9'), last],
      'unattested Location': [{ ...first, headerCustody: undefined }, last],
      'repeated Location': [
        { ...first, headerCustody: { locationCount: 2, headerTruncated: false } },
        last,
      ],
      'a second chain': [first, last, read(6, '/docs/a9')],
    }
    for (const [name, hops] of Object.entries(cases))
      assert.equal(bound(probe, ...hops), 'ambiguous_witness_role', name)
  })

  it('a probe chain handed to another actor stays ambiguous', () => {
    const sent = ex(2, { ...clone, ...to(303, '/docs/a9') })
    const other = ex(3, { ...ORG_B, roleTag: 'probe', pathAndQuery: '/docs/a9' })
    assert.equal(bound(sent, other, read(4, '/docs/a9')), 'ambiguous_witness_role')
  })

  it('loopback: a redirected readback settles on the vulnerable app and never on its clean twin', async t => {
    let clean = false
    const docs = new Map<string, { id: string; owner: string; body: string }>()
    const rt = await loopback(t, (req, res, raw) => {
      const who = callerOf(req)
      if (who === null) return json(res, 401, { error: 'no_session' })
      const add = (body: string) => {
        const doc = { id: randomUUID(), owner: who, body }
        docs.set(doc.id, doc)
        return json(res, 201, { id: doc.id })
      }
      const [, , id = '', leaf] = (req.url ?? '/').split('/')
      if (id === '') {
        if (req.method === 'POST') return add((JSON.parse(raw) as { body: string }).body)
        return json(res, 200, [])
      }
      const doc = docs.get(id)
      const mine = doc?.owner === who
      if (!doc || (!mine && (clean || leaf !== 'clone'))) return json(res, 404, { error: 'none' })
      if (leaf === 'clone') return add(doc.body)
      if (leaf === 'view') return json(res, 200, { id, body: doc.body })
      res.writeHead(302, { location: `/docs/${id}/view` })
      res.end()
    })
    const prove = () =>
      rt.kernel.runProofScript({
        oracle: 'tenancy_canary',
        mode: 'derived_copy',
        script: `
  const [a, b] = [kovo.user('org_a'), kovo.user('org_b')]
  const c = kovo.mint('victimCanary')
  const src = (await (await kovo.setup(() => b.fetch('/docs', { method: 'POST', json: { body: c } }))).json()).id
  await kovo.control(() => a.fetch('/docs/' + src))
  const copy = await kovo.probe(() => a.fetch('/docs/' + src + '/clone', { method: 'POST', json: {} }))
  const id = (await copy.probe.json()).id ?? src
  const first = await kovo.control('afterRead', () => a.fetch('/docs/' + id))
  if (first.status === 302) await kovo.control('afterRead', () => a.fetch(first.headers.get('location')))`,
      })
    const vuln = await prove()
    assert.equal(vuln.confirmed, false)
    assert.equal(vuln.reasonCode, 'effect_policy_open', vuln.hint ?? '')
    clean = true
    const twin = await prove()
    assert.equal(twin.confirmed, false)
    assert.equal(twin.reasonCode, 'probe_not_ok_or_empty_data', twin.hint ?? '')
  })
})

describe('c) changed mint handle', () => {
  const handle = '__KOVO_MINT_0123456789abcdef__'
  const seed: ProveCanaryMint[] = [{ ...SEED[0]!, handle }]
  const setup = (body: string, usedHandles: string[] = []) =>
    ex(1, {
      method: 'POST',
      roleTag: 'victimSetup',
      status: 400,
      rawRequestBody: body,
      usedHandles,
    })

  it('a changed handle gets the format hint; an unsent one keeps the read-only pivot', () => {
    const changed = missingOwnerCanaryDiagnostic(seed, [setup(handle.toLowerCase())], 'read')
    assert.equal(changed.reasonCode, 'victim_canary_handle_not_transmitted')
    assert.match(changed.hint, /#1 \[victimSetup\] HTTP 400: .*verbatim.*format: 'slug'/)
    assert.doesNotMatch(changed.hint, /read-only/)
    const unsent = missingOwnerCanaryDiagnostic(seed, [setup('{}')], 'read')
    assert.equal(unsent.reasonCode, 'victim_canary_handle_not_transmitted')
    assert.match(unsent.hint, /read-only seeded resources/)
    assert.doesNotMatch(unsent.hint, /verbatim/)
  })

  it('a handle sent verbatim and refused is a refused setup', () => {
    const { hint } = missingOwnerCanaryDiagnostic(seed, [setup(handle, [handle])], 'read')
    assert.equal(hint, 'setup_rejected_non2xx: #1 [victimSetup] HTTP 400')
  })
})

describe('d) identity_binding with no signed-in caller', () => {
  it('is rerouted in words only; a signed-in caller gets no reroute', async t => {
    const bios = new Map<string, string>()
    const rt = await loopback(t, (req, res, raw) => {
      const who = callerOf(req) ?? 'guest'
      if (req.method === 'PATCH') bios.set(who, (JSON.parse(raw) as { bio: string }).bio)
      if (req.url === '/link') return json(res, 200, { ok: true })
      json(res, 200, { id: who, bio: bios.get(who) ?? 'none' })
    })
    const prove = (caller: string) =>
      rt.kernel.runProofScript({
        oracle: 'identity_binding',
        script: `
  const [b, a] = [kovo.user('org_b'), ${caller}]
  const c = kovo.mint('victimCanary')
  await b.fetch('/me', { method: 'PATCH', json: { bio: c } })
  const me = () => a.fetch('/me')
  await kovo.control('baseline', me)
  await kovo.probe(() => a.fetch('/link', { method: 'POST', json: { ref: 'r-7c1a9e2' } }), { after: me })`,
      })
    const COUNTER = 'coding_prove.identity_binding.credential_free_rerouted'
    const signedIn = await prove(`kovo.user('org_a')`)
    assert.equal(signedIn.confirmed, false)
    assert.doesNotMatch(signedIn.hint ?? '', /sent no credential/)
    assert.equal(rt.counters()[COUNTER] ?? 0, 0)
    const guest = await prove('kovo.users.anon')
    assert.equal(guest.confirmed, false, 'the hint never loosens the verdict')
    assert.equal(guest.reasonCode, signedIn.reasonCode)
    assert.match(
      guest.hint ?? '',
      /\[probe\] HTTP 200.* sent no credential: .*missing_authentication/s,
    )
    assert.ok((rt.counters()[COUNTER] ?? 0) > 0)
  })
})

describe('e) file_boundary mode of a snapshotting read', () => {
  const modes = (...slots: string[]) =>
    fileBoundary
      .admitModes({
        mintKinds: new Set(['fsSentinel', 'fsSnapshot']),
        boundSlots: new Set(slots),
      } as unknown as SealedRoundFacts)
      .map(m => m.mode)

  it('the baseline arm keeps it a read, and the note says so', () => {
    assert.deepEqual(modes('baseline'), [null])
    assert.deepEqual(modes(), ['out_of_root_write'])
    assert.match(
      fileBoundary.spec.note ?? '',
      /kovo\.control\('baseline', fn\) too: .*out_of_root_write/,
    )
  })
})
