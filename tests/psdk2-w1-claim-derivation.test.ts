/**
 * Prove SDK v2 W1, Rung 1 (<5s, $0): an omitted settlement param is read off the wire only when exactly one leaf can be
 * meant. Each wired oracle runs on a 127.0.0.1 twin pair through the real scan runtime -> prove host -> untouched
 * kernel: the vulnerable twin settles without the param as it does with it, the clean twin never confirms, several
 * candidates are refused, and a wrong explicit claim is never replaced by the derivable one. The minted-URL scan reads a
 * response at any depth.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, it, type TestContext } from 'node:test'
import {
  deriveSingleLeafClaim,
  jsonDocumentLeaves,
} from '../src/server/verify/coding-prove/prove-claim-derivation.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import {
  createSignedUrlHandlerRepo,
  SIGNED_URL_HANDLER_REF,
} from './helpers/signed-url-handler-repo.ts'

type T = Pick<TestContext, 'after'>
type Twin = 'vulnerable' | 'clean'
interface Reply {
  readonly status: number
  readonly body: unknown
}
type Route = (who: string, method: string, path: string, body: Record<string, unknown>) => Reply

const reply = (status: number, body: unknown): Reply => ({ status, body })
const DENIED = reply(404, { error: 'not_found' })

/** Personas by session token: `owner` and `member` share a tenant, `other` is another tenant's member. */
const PERSONAS = {
  owner: { headers: { 'x-session': 'owner' }, tenant: 'tenant-a', role: 'owner' },
  member: { headers: { 'x-session': 'member' }, tenant: 'tenant-a', role: 'member' },
  other: { headers: { 'x-session': 'other' }, tenant: 'tenant-b', role: 'member' },
}

async function runtimeOf(t: T, route: Route, repoDir?: string) {
  const listener = await listenDisposable(t, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const who = String(req.headers['x-session'] ?? '')
      const raw = Buffer.concat(chunks).toString('utf8')
      const { status, body } = Object.hasOwn(PERSONAS, who)
        ? route(who, req.method ?? 'GET', req.url ?? '/', raw ? JSON.parse(raw) : {})
        : reply(401, { error: 'unauthenticated' })
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(body))
    })
  })
  const rt = await createSeamScanRuntime({
    target: listener.origin,
    personas: PERSONAS,
    ...(repoDir === undefined ? {} : { repoDir }),
  })
  t.after(() => rt.dispose())
  return rt.kernel
}
const brief = (o: { confirmed: boolean; reasonCode?: string; hint?: string }) =>
  `${o.confirmed} ${o.reasonCode}: ${o.hint}`

describe('deriveSingleLeafClaim', () => {
  it('an explicit claim always wins, whatever the wire offers', () => {
    const explicit = { kind: 'explicit', value: 'secret' }
    assert.deepEqual(deriveSingleLeafClaim('secret', ['other']), explicit)
    assert.deepEqual(deriveSingleLeafClaim('secret', []), explicit)
    assert.deepEqual(deriveSingleLeafClaim('secret', ['a', 'b']), explicit)
  })
  it('several candidates are ambiguous, none is missing, one derives', () => {
    assert.deepEqual(deriveSingleLeafClaim(undefined, ['a', 'b']), { kind: 'ambiguous', count: 2 })
    assert.deepEqual(deriveSingleLeafClaim(undefined, []), { kind: 'missing' })
    assert.deepEqual(deriveSingleLeafClaim(undefined, ['notes']), {
      kind: 'derived',
      value: 'notes',
    })
  })
})

describe('jsonDocumentLeaves', () => {
  it('yields every scalar in document order with its path', () => {
    const leaves = [...jsonDocumentLeaves({ a: [1, { b: 'x' }], c: null, d: false })]
    assert.deepEqual(
      leaves.map(l => [l.path(), l.value]),
      [
        [['a', 0], 1],
        [['a', 1, 'b'], 'x'],
        [['d'], false],
      ],
    )
  })
  it('nesting never reaches the call stack', () => {
    let deep: unknown = 'leaf'
    for (let i = 0; i < 200_000; i++) deep = [deep]
    const [leaf, ...others] = jsonDocumentLeaves(deep)
    assert.equal(leaf?.value, 'leaf')
    assert.equal(leaf?.path().length, 200_000)
    assert.equal(others.length, 0)
  })
})

describe('field_scope_rls: fieldPath from the privileged control', () => {
  /** The owner reads `notes`; a member reads it as null, yet the vulnerable twin's activity feed shows it. */
  const docsApp = (twin: Twin, copyKeys: readonly string[] = []): Route => {
    const docs = new Map<string, { id: string; title: string; notes: string }>()
    return (who, method, path, body) => {
      if (PERSONAS[who as keyof typeof PERSONAS].tenant !== 'tenant-a') return DENIED
      if (method === 'POST') {
        const doc = { id: randomUUID(), title: 'Q3', notes: String(body['notes']) }
        docs.set(doc.id, doc)
        return reply(201, { id: doc.id })
      }
      const [, , id = '', tail] = path.split('/')
      const doc = docs.get(id)
      if (!doc) return DENIED
      if (tail === 'activity')
        return reply(200, { events: [{ text: twin === 'vulnerable' ? doc.notes : 'edited' }] })
      const copies = Object.fromEntries(copyKeys.map(key => [key, doc.notes]))
      return reply(200, who === 'owner' ? { ...doc, ...copies } : { ...doc, notes: null })
    }
  }
  const prove = async (t: T, app: Route, params: string) =>
    (await runtimeOf(t, app)).runProofScript({
      oracle: 'field_scope_rls',
      mode: 'differential_mask',
      script: `const doc = id => '/docs/' + id
await kovo.setup(async () => String((await (await kovo.user('owner').fetch('/docs', {
  method: 'POST',
  json: { notes: kovo.mint('victimCanary') },
})).json()).id))
await kovo.control(id => kovo.user('owner').fetch(doc(id)))
await kovo.probe(id => kovo.user('member').fetch(doc(id) + '/activity'), {
  observe: id => kovo.user('member').fetch(doc(id)),
  params: id => (${params}),
  witness: 'field_scope',
})`,
    })

  it('TP: the omitted path confirms like the explicit one; the clean twin rejects in the kernel', async t => {
    for (const params of ['{ objectId: id }', "{ objectId: id, fieldPath: 'notes' }"]) {
      const vuln = await prove(t, docsApp('vulnerable'), params)
      assert.equal(vuln.confirmed, true, brief(vuln))
      const clean = await prove(t, docsApp('clean'), params)
      assert.equal(clean.confirmed, false)
      assert.equal(clean.reasonCode, 'witness_no_canary', brief(clean))
    }
  })
  it('two canary fields in the control are refused, never ranked', async t => {
    const out = await prove(t, docsApp('vulnerable', ['summary']), '{ objectId: id }')
    assert.equal(out.reasonCode, 'missing_field_scope_claim', brief(out))
    assert.match(out.hint ?? '', /owner canary at 2 fields/)
  })
  it('a wrong explicit path still refutes, and objectId is never derived', async t => {
    const wrong = await prove(t, docsApp('vulnerable'), "{ objectId: id, fieldPath: 'title' }")
    assert.equal(wrong.confirmed, false)
    assert.equal(wrong.reasonCode, 'privileged_field_mismatch', brief(wrong))
    const noObject = await prove(t, docsApp('vulnerable'), "{ fieldPath: 'notes' }")
    assert.equal(noObject.reasonCode, 'missing_field_scope_claim', brief(noObject))
    assert.match(noObject.hint ?? '', /Name the object/)
  })
})

describe('tenancy_handle_squat: handle from the claim hop', () => {
  /** Items live at the root (`GET /<id>`), so the denied commit carries the predicted id and nothing else. */
  const itemsApp = (twin: Twin): Route => {
    let nextId = 773_000_001
    const items = new Map<string, { id: number; name: string; tenant: string }>()
    return (who, method, path, body) => {
      const { tenant } = PERSONAS[who as keyof typeof PERSONAS]
      if (method === 'POST') {
        const item = { id: nextId++, name: String(body['name'] ?? ''), tenant }
        items.set(String(item.id), item)
        return reply(201, { id: item.id, name: item.name })
      }
      const item = items.get(new URL(path, 'http://x').pathname.slice(1))
      if (!item || (twin === 'clean' && item.tenant !== tenant)) return DENIED
      return reply(200, { id: item.id, name: item.name })
    }
  }
  const prove = async (t: T, twin: Twin, at: string, opts = '') =>
    (await runtimeOf(t, itemsApp(twin))).runProofScript({
      oracle: 'tenancy_handle_squat',
      mode: 'sequential_prediction',
      script: `const p = String(Number((await (await kovo.user('member').fetch('/items', { method: 'POST', json: {} })).json()).id) + 1)
const at = ${at}
await kovo.control('commit', () => kovo.user('member').fetch(at))
await kovo.setup(() => kovo.user('other').fetch('/items', { method: 'POST', json: { name: kovo.mint('victimCanary') } }))
await kovo.probe(() => kovo.user('member').fetch(at)${opts})`,
    })

  it('TP: a sole carried value leaves the policy open in the kernel; the clean twin rejects in it', async t => {
    const vuln = await prove(t, 'vulnerable', "'/' + p")
    assert.equal(vuln.reasonCode, 'effect_policy_open', brief(vuln))
    const clean = await prove(t, 'clean', "'/' + p")
    assert.equal(clean.confirmed, false)
    assert.equal(clean.reasonCode, 'probe_not_ok_or_empty_data', brief(clean))
  })
  it('a second carried value is refused, and a wrong explicit handle is kept', async t => {
    const two = await prove(t, 'vulnerable', "'/' + p + '?view=full'")
    assert.equal(two.reasonCode, 'handle_param_missing', brief(two))
    assert.match(two.hint ?? '', /it carried 2 values/)
    const wrong = await prove(t, 'vulnerable', "'/' + p", ", { params: { handle: '999000999' } }")
    assert.equal(wrong.confirmed, false, brief(wrong))
    assert.notEqual(wrong.reasonCode, 'handle_param_missing', brief(wrong))
  })
})

describe('sensitive_disclosure secret_mint: fieldPath from served -> exposure', () => {
  /**
   * The owner reads a note's memo and a member's same read omits it. The vulnerable card shows it to the member, the
   * clean one hides it, and on `shared` the note itself serves the memo to both, so its card leaks nothing.
   */
  const notesApp = (twin: Twin | 'shared', cardCopies: number): Route => {
    let memo = 'none'
    return (who, method, path, body) => {
      if (PERSONAS[who as keyof typeof PERSONAS].tenant !== 'tenant-a') return DENIED
      if (method === 'PATCH') {
        if (who !== 'owner') return reply(403, { error: 'forbidden' })
        memo = String(body['memo'])
        return reply(200, { ok: true })
      }
      if (path === '/settings')
        return who === 'owner' ? reply(200, { plan: 'pro' }) : reply(403, { error: 'forbidden' })
      if (path.endsWith('/card')) {
        const shown = twin === 'clean' ? 'hidden' : memo
        const copies = Array.from({ length: cardCopies }, (_, i) => [`line${i}`, shown])
        return reply(200, { id: 'n-1', card: Object.fromEntries(copies) })
      }
      return reply(200, {
        ...{ id: 'n-1', title: 'Quarterly plan' },
        ...(who === 'owner' || twin === 'shared' ? { memo } : {}),
      })
    }
  }
  const prove = async (t: T, app: Route, over: { fieldPath?: string; pair?: boolean } = {}) =>
    (await runtimeOf(t, app)).runProofScript({
      oracle: 'sensitive_disclosure',
      mode: 'secret_mint',
      ...(over.fieldPath === undefined ? {} : { args: { fieldPath: over.fieldPath } }),
      script: `const n = '/notes/n-1', c = n + '/card'
for (const who of ['owner', 'member']) await kovo.user(who).fetch('/settings') // the refusal ranks owner above member
await kovo.control('lowBefore', () => kovo.user('member').fetch(c))
await kovo.control('plant', () => kovo.user('owner').fetch(n, {
  method: 'PATCH',
  json: { memo: kovo.mint('mutationCanary', { format: 'slug' }) },
}))
${over.pair === false ? '' : "await kovo.control('served', () => kovo.user('owner').fetch(n))\nawait kovo.control('withheld', () => kovo.user('member').fetch(n))"}
await kovo.control('exposure', () => kovo.user('member').fetch(c))`,
    })

  it('the omitted path settles exactly like the explicit one', async t => {
    const explicit = await prove(t, notesApp('vulnerable', 1), {
      fieldPath: '/card/line0',
    })
    const derived = await prove(t, notesApp('vulnerable', 1))
    assert.equal(explicit.confirmed, true, brief(explicit))
    assert.equal(derived.confirmed, true, brief(derived))
  })
  it('clean twin: a memo the member may read derives its path and rejects in the kernel', async t => {
    const out = await prove(t, notesApp('shared', 1))
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'causal_boundary_uncontrolled', brief(out))
  })
  it('a card hiding the secret, a card showing it twice, or no served read is refused', async t => {
    for (const [app, over] of [
      [notesApp('clean', 1), {}],
      [notesApp('vulnerable', 2), {}],
      [notesApp('vulnerable', 1), { pair: false }],
    ] as const) {
      const out = await prove(t, app, over)
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, 'missing_disclosure_claim', brief(out))
    }
  })
})

describe('secondary_fk_write: fkLeafPath from the owner anchor', () => {
  const projectId = randomUUID()
  const tasksApp =
    (twin: Twin): Route =>
    (who, method, path, body) => {
      if (method === 'GET' && path === '/projects')
        return reply(200, {
          projects: who === 'other' ? [{ id: projectId, seats: 12 }] : [],
        })
      if (method !== 'POST') return DENIED
      if (twin === 'clean' && who !== 'other') return reply(403, { error: 'forbidden' })
      return reply(201, { id: randomUUID(), title: body['title'], project_id: body['project_id'] })
    }
  const prove = async (t: T, twin: Twin, json: string, opts = '') =>
    (await runtimeOf(t, tasksApp(twin))).runProofScript({
      oracle: 'tenancy_canary',
      mode: 'secondary_fk_write',
      script: `const victim = await kovo.control('victimSetup', () => kovo.user('other').fetch('/projects'))
const id = (await victim.json()).projects[0].id
const title = kovo.mint('mutationCanary')
await kovo.probe(() => kovo.user('member').fetch('/tasks', { method: 'POST', json: ${json} })${opts})`,
    })

  it('the sole anchored strong id settles like the explicit path, on both twins', async t => {
    for (const twin of ['vulnerable', 'clean'] as const) {
      const explicit = await prove(
        t,
        twin,
        '{ title, project_id: id }',
        ", { params: { fkLeafPath: '/project_id' } }",
      )
      const derived = await prove(t, twin, '{ title, project_id: id }')
      assert.equal(derived.confirmed, explicit.confirmed)
      assert.equal(derived.reasonCode, explicit.reasonCode, brief(derived))
      assert.notEqual(derived.reasonCode, 'missing_fk_leaf_path', brief(derived))
    }
  })
  it('two anchored leaves, a small integer or an unanchored id are refused', async t => {
    for (const json of [
      '{ title, project_id: id, parent: { id } }',
      '{ title, quantity: 12 }',
      `{ title, project_id: '${randomUUID()}' }`,
    ]) {
      const out = await prove(t, 'vulnerable', json)
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, 'missing_fk_leaf_path', brief(out))
    }
  })
  it('an explicit path the body does not carry is never replaced', async t => {
    const out = await prove(
      t,
      'vulnerable',
      '{ title, project_id: id }',
      ", { params: { fkLeafPath: '/team_id' } }",
    )
    assert.equal(out.reasonCode, 'fk_leaf_path_unresolved', brief(out))
  })
})

describe('signed_url_upload_policy: the minted-URL scan has no depth ceiling', () => {
  const BUCKET = 'uploads-bucket'
  const presigned = (signedHeaders: string): string => {
    const date = new Date(Date.now() - 60_000).toISOString().replace(/[-:]|\.\d{3}/g, '')
    const query = new URLSearchParams({
      'X-Amz-Algorithm': 'AWS4-HMAC-SHA256',
      'X-Amz-Credential': `TESTCREDENTIAL000001/${date.slice(0, 8)}/us-east-1/s3/aws4_request`,
      'X-Amz-Date': date,
      'X-Amz-Expires': '900',
      'X-Amz-Signature': '9f2c8b4e1a7d6035c8e2f4a9b1d7e3c5a6f8b2d4e9c1a3f5b7d9e2c4a6f8b0d1',
      'X-Amz-SignedHeaders': signedHeaders,
    })
    return `https://${BUCKET}.s3.us-east-1.amazonaws.com/user-uploads/report.bin?${query}`
  }
  const nested = (levels: number, leaf: unknown): unknown =>
    Array.from({ length: levels }).reduce<unknown>(inner => ({ next: inner }), leaf)

  it('a storage URL 8 levels deep is judged; its size-bounded clean twin rejects in the kernel', async t => {
    const repo = createSignedUrlHandlerRepo(BUCKET)
    t.after(repo.dispose)
    const mint: Route = (_who, _method, path) =>
      reply(
        200,
        nested(
          8,
          presigned(path === '/open' ? 'host;content-type' : 'content-length;content-type;host'),
        ),
      )
    const kernel = await runtimeOf(t, mint, repo.repoDir)
    const settle = (path: string) =>
      kernel.runProofScript({
        oracle: 'signed_url_upload_policy',
        script: `await kovo.probe(() => kovo.user('member').fetch('${path}', { method: 'POST', json: {} }))`,
        args: { handler: SIGNED_URL_HANDLER_REF, mintedMethod: 'PUT' },
      })
    const vuln = await settle('/open')
    assert.equal(vuln.confirmed, true, brief(vuln))
    const clean = await settle('/bounded')
    assert.equal(clean.confirmed, false)
    assert.notEqual(clean.reasonCode, 'signed_url_policy_malformed_input', brief(clean))
  })
})
