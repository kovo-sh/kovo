/**
 * recall-074ad9ed52: the tenancy write readback's host jar-ablation replay (`prove-jar-snapshot-replay.ts`). A target that
 * rotates or introduces a non-auth jar cookie between the owner's `beforeRead` and `afterRead` makes the two arms differ
 * on `jar_entry` atoms alone, and the kernel refuses the pair (`readback_operation_mismatch`). The host re-sends the
 * `afterRead` once under the exact broker-custodied jar `beforeRead` presented; the untouched kernel judges that pair.
 *
 * Rung-1 loopback over the production spine (real broker, real fact log, real settlement, real kernel): each twin app
 * only changes which cookies its responses set and how a read uses them.
 * Defensive QA verification only: loopback fixture app.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage } from 'node:http'
import { after, describe, it } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  captureJarSnapshot,
  pinnedJarEntriesOf,
} from '../src/server/boundary/transport/broker-jar-snapshot.ts'
import type { JarCookieEntry } from '../src/server/boundary/transport/broker-jar-types.ts'
import { roundReadbackJarSessionKey } from '../src/server/broker-session-isolation.ts'
import { freezeHostArmIdentity } from '../src/server/core/ports/arm-identity-port.ts'
import { jarDriftOf } from '../src/server/verify/coding-prove/prove-jar-snapshot-replay.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

const OWNER_SESSION = 'sess-owner-2c7e9a0b41d3f8'
const PEER_SESSION = 'sess-peer-8f1d3b5a7c9e02'
const COUNTER = 'coding_prove.tenancy.jar_replay'

type Twin =
  | 'rotating_analytics' // TP: every response rotates one analytics cookie
  | 'introduced_cookie' // TP: a page the owner visits after `beforeRead` plants the jar's first cookie
  | 'tenant_selector' // clean: the peer writes its own tenant's copy; the owner's selector cookie then moves there
  | 'single_use_session' // clean: a jar session cookie each read spends; a spent one is refused
  | 'single_use_vault_session' // clean: the persona's own session cookie is the single-use one
  | 'delete_introduced_cookie' // TP: the delete form plants an anti-forgery cookie between the owner's reads
  | 'delete_ignored_introduced' // clean: same drift, but the peer's delete answers 200 and changes nothing
  | 'delete_masked_session' // clean: a rotated jar session whose spent value answers 404, and the delete never lands

interface Line {
  readonly user: string
  readonly method: string
  readonly path: string
  readonly status: number
  readonly cookies: ReadonlyMap<string, string>
}

function cookiesOf(req: IncomingMessage): Map<string, string> {
  const out = new Map<string, string>()
  for (const part of String(req.headers.cookie ?? '').split(';')) {
    const i = part.indexOf('=')
    if (i > 0) out.set(part.slice(0, i).trim(), part.slice(i + 1).trim())
  }
  return out
}

const scriptOf = (between: string, method: 'PUT' | 'DELETE'): string => `
  const vc = kovo.mint('victimCanary');
  const mc = kovo.mint('mutationCanary');
  const created = await kovo.http('owner', { method: 'POST', url: '/api/docs', json: { title: vc } }); kovo.bind({ victimSetup: created });
  const id = (await created.json()).id;
  kovo.bind({ beforeRead: await kovo.http('owner', { method: 'GET', url: '/api/docs/' + id }) });
  ${between}
  await kovo.diff({ probe: () => kovo.http('peer', { method: '${method}', url: '/api/docs/' + id${method === 'PUT' ? ', json: { title: mc }' : ''} }) });
  kovo.bind({ afterRead: await kovo.http('owner', { method: 'GET', url: '/api/docs/' + id }) });
`

/** Document app: `PUT /api/docs/:id` is not tenant-checked, except on the `tenant_selector` clean twin. */
async function run(twin: Twin) {
  const users = new Map([
    [OWNER_SESSION, 'owner'],
    [PEER_SESSION, 'peer'],
  ])
  /** `tenant/id` -> title. The `tenant_selector` twin keeps one copy of a document id per tenant. */
  const docs = new Map<string, string>()
  const live = new Set<string>()
  const wire: Line[] = []
  let ids = 400
  let tick = 0
  const srv = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8')
      const path = new URL(req.url ?? '/', 'http://localhost').pathname
      const method = req.method ?? ''
      const cookies = cookiesOf(req)
      const sid = cookies.get('app_session') ?? ''
      const user = users.get(sid) ?? null
      const send = (status: number, val: unknown, setCookie: readonly string[] = []) => {
        wire.push({ user: user ?? 'anon', method, path, status, cookies })
        const rotated = twin === 'rotating_analytics' ? [`_ga_X=GA1.2.${++tick}.77; Path=/`] : []
        res.writeHead(status, {
          'content-type': 'application/json',
          'set-cookie': [...setCookie, ...rotated],
        })
        res.end(JSON.stringify(val))
      }
      if (user === null) return send(401, { error: 'unauthorized' })
      const minted = (name: string) => {
        const value = `one-time-${++tick}-5b7d9f1a3c`
        live.add(value)
        return `${name}=${value}; Path=/; HttpOnly`
      }
      if (path === '/forms/delete')
        return send(200, { form: 'delete' }, ['csrftoken=tok-5b7d9f1a3c5e; Path=/'])
      if (path === '/switch')
        return send(200, { org: 'org-b' }, ['current_org=org-b; Path=/; HttpOnly'])
      const org = twin === 'tenant_selector' && user === 'peer' ? 'org-b' : 'org-a'
      if (path === '/api/docs' && method === 'POST') {
        const id = String(++ids)
        const { title } = JSON.parse(raw) as { title: string }
        docs.set(`${org}/${id}`, title)
        if (twin === 'tenant_selector') docs.set(`org-b/${id}`, 'org-b copy')
        const first =
          twin === 'tenant_selector'
            ? ['current_org=org-a; Path=/; HttpOnly']
            : twin === 'single_use_session' || twin === 'delete_masked_session'
              ? [minted('read_ticket')]
              : []
        return send(201, { id, title }, first)
      }
      const id = /^\/api\/docs\/(\d+)$/.exec(path)?.[1]
      if (id === undefined) return send(404, { error: 'not_found' })
      if (method === 'PUT') {
        const key = `${org}/${id}`
        if (!docs.has(key)) return send(404, { error: 'not_found' })
        const { title } = JSON.parse(raw) as { title: string }
        docs.set(key, title)
        return send(200, { id, title })
      }
      if (method === 'DELETE') {
        if (twin === 'delete_introduced_cookie') docs.delete(`org-a/${id}`)
        return send(200, { deleted: id })
      }
      if (method !== 'GET') return send(405, {})
      if (user !== 'owner') return send(404, { error: 'not_found' })
      const readOrg = twin === 'tenant_selector' ? (cookies.get('current_org') ?? 'org-a') : 'org-a'
      const title = docs.get(`${readOrg}/${id}`)
      if (title === undefined) return send(404, { error: 'not_found' })
      if (twin === 'single_use_session' || twin === 'delete_masked_session') {
        const spent = twin === 'single_use_session' ? 401 : 404
        if (!live.delete(cookies.get('read_ticket') ?? '')) return send(spent, { error: 'gone' })
        return send(200, { id, title }, [minted('read_ticket')])
      }
      if (twin === 'single_use_vault_session') {
        users.delete(sid)
        const next = `sess-owner-${++tick}-7a9b1c3d5e7f`
        users.set(next, 'owner')
        return send(200, { id, title }, [`app_session=${next}; Path=/; HttpOnly`])
      }
      return send(200, { id, title })
    })
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  const addr = srv.address()
  assert.ok(addr && typeof addr !== 'string')
  disposers.push(
    () =>
      new Promise<void>(resolve => {
        srv.closeAllConnections()
        srv.close(() => resolve())
      }),
  )
  const rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${addr.port}`,
    personas: {
      owner: { cookies: { app_session: OWNER_SESSION }, tenant: 'tenant-a', role: 'admin' },
      peer: { cookies: { app_session: PEER_SESSION }, tenant: 'tenant-b', role: 'admin' },
    },
  })
  disposers.push(() => rt.dispose())
  const deletes = twin.startsWith('delete_')
  const between =
    twin === 'introduced_cookie' || (deletes && twin !== 'delete_masked_session')
      ? "await kovo.http('owner', { method: 'GET', url: '/forms/delete' });"
      : twin === 'tenant_selector'
        ? "await kovo.http('owner', { method: 'GET', url: '/switch' });"
        : ''
  const out = await rt.kernel.runProofScript({
    oracle: 'tenancy_canary',
    mode: deletes ? 'delete' : 'write',
    targetPath: '/api/docs/401',
    script: scriptOf(between, deletes ? 'DELETE' : 'PUT'),
  })
  const counters = rt.counters()
  const count = (name: string): number => counters[`${COUNTER}.${name}`] ?? 0
  const ownerReads = wire.filter(
    w => w.user === 'owner' && w.method === 'GET' && w.path === '/api/docs/401',
  )
  return { out, ownerReads, count, counters }
}

const brief = (out: ProofScriptOutcome): string =>
  JSON.stringify({ c: out.confirmed, rc: out.reasonCode, r: out.round })

const MISMATCH = 'readback_operation_mismatch'
const pairs = (r: { readonly cookies: ReadonlyMap<string, string> } | undefined) =>
  Object.fromEntries(r?.cookies ?? [])

describe('write readback: the host replays the after-read under the before-read jar', () => {
  it('TP: a rotated analytics cookie; the replay presents the before-read value and confirms', async () => {
    const { out, ownerReads, count } = await run('rotating_analytics')
    const [before, afterRead] = ownerReads
    const replay = ownerReads.at(-1)
    assert.notDeepEqual(pairs(before), pairs(afterRead), 'the live after-read drifted')
    assert.deepEqual(pairs(replay), pairs(before))
    assert.equal(out.confirmed, true, brief(out))
    assert.ok(count('recovered') > 0)
  })

  it('TP: a cookie introduced after the before-read is omitted from the replay and it confirms', async () => {
    const { out, ownerReads, count } = await run('introduced_cookie')
    assert.deepEqual(pairs(ownerReads[0]), { app_session: OWNER_SESSION })
    assert.ok(ownerReads[1]?.cookies.has('csrftoken'), 'the live after-read carries the new cookie')
    assert.deepEqual(pairs(ownerReads.at(-1)), { app_session: OWNER_SESSION })
    assert.equal(out.confirmed, true, brief(out))
    assert.ok(count('recovered') > 0)
  })

  it('clean twin: a moved tenant selector is restored, the untouched document is served, never confirms', async () => {
    const { out, ownerReads, count } = await run('tenant_selector')
    assert.equal(ownerReads[1]?.cookies.get('current_org'), 'org-b')
    assert.equal(ownerReads.at(-1)?.cookies.get('current_org'), 'org-a')
    assert.equal(ownerReads.at(-1)?.status, 200)
    assert.equal(out.confirmed, false, brief(out))
    assert.equal(count('still_rejected'), 1)
  })

  it('clean twin: a spent single-use jar session refuses the replay, never confirms', async () => {
    const { out, ownerReads, count } = await run('single_use_session')
    assert.equal(ownerReads.at(-1)?.status, 401)
    assert.equal(out.confirmed, false, brief(out))
    assert.equal(count('still_rejected'), 1)
  })

  it('clean twin: a rotated persona session is no jar-only drift: nothing is replayed', async () => {
    const { out, count, counters } = await run('single_use_vault_session')
    assert.equal(out.reasonCode, MISMATCH, brief(out))
    assert.equal(count('ineligible.not_jar_only_drift'), 1)
    assert.equal(counters['coding_prove.control_replay.jar_snapshot_dispatched'], undefined)
  })
})

describe('delete readback: an absence is replayed only under a jar whose every cookie is still live', () => {
  it('TP: a cookie introduced by the delete form is omitted and the held delete confirms', async () => {
    const { out, count } = await run('delete_introduced_cookie')
    assert.equal(out.confirmed, true, brief(out))
    assert.ok(count('recovered') > 0)
  })

  it('clean twin: an ignored delete still serves the document to the replay, never confirms', async () => {
    const { out, ownerReads, count } = await run('delete_ignored_introduced')
    assert.equal(ownerReads.at(-1)?.status, 200)
    assert.equal(out.confirmed, false, brief(out))
    assert.equal(count('still_rejected'), 1)
  })

  it('clean twin: a spent jar session masked as 404 is never replayed as a deletion', async () => {
    const { out, count, counters } = await run('delete_masked_session')
    assert.equal(out.confirmed, false, brief(out))
    assert.equal(count('ineligible.delete_jar_replaced'), 1)
    assert.equal(counters['coding_prove.control_replay.jar_snapshot_dispatched'], undefined)
  })
})

describe('broker jar snapshot custody', () => {
  const FROZEN = roundReadbackJarSessionKey('r1:snapshot')
  const cookie = { name: 'pref', value: 'value-3f9c1d', path: '/' }
  const entry = { cookie } as JarCookieEntry
  const read = {
    ...{ req: { session: 'jar-round' }, runKey: 'run-1', persona: 'owner' },
    ...{ origin: 'http://127.0.0.1:1', method: 'GET' },
  }
  const handle = captureJarSnapshot(read, new Map([['pref', [entry]]]))
  assert.ok(handle)
  const pinned = { ...read, req: { session: FROZEN, pinnedJarSnapshot: handle } }

  it('the handle reveals nothing and pins only its own run, persona, origin and fork', () => {
    assert.equal(JSON.stringify(handle), '{}')
    assert.deepEqual(Reflect.ownKeys(handle), [])
    assert.deepEqual(pinnedJarEntriesOf(pinned), { kind: 'pinned', entries: [entry] })
    const forkDial = {
      forkId: 'f1',
      loopbackOrigin: read.origin,
      canonicalOrigin: read.origin,
      s0Epoch: null,
      templateId: null,
    }
    for (const other of [
      { ...pinned, runKey: 'run-2' },
      { ...pinned, persona: 'peer' },
      { ...pinned, persona: null },
      { ...pinned, origin: 'http://127.0.0.1:2' },
      { ...pinned, method: 'POST' },
      { ...pinned, req: { ...pinned.req, session: 'jar-round' } },
      { ...pinned, req: { ...pinned.req, forkDial } },
      { ...pinned, req: { ...pinned.req, pinnedJarSnapshot: { ...handle } } },
    ])
      assert.equal(pinnedJarEntriesOf(other).kind, 'refused')
  })

  it('only a persona bodiless read on a session-labelled jar is snapshotted', () => {
    const none = new Map<string, readonly JarCookieEntry[]>()
    assert.equal(captureJarSnapshot({ ...read, method: 'POST' }, none), null)
    assert.equal(captureJarSnapshot({ ...read, persona: null }, none), null)
    assert.equal(captureJarSnapshot({ ...read, req: {} }, none), null)
    assert.equal(captureJarSnapshot(pinned, none), null)
  })
})

describe('jar-only drift gate', () => {
  const h = (c: string) => c.repeat(64)
  const cookie = (name: string, value: string) => ({
    ...{ carrier: 'cookie', name, valueHmac: h(value) },
    source: { kind: 'jar_entry', guest: false },
  })
  const arm = (jar: readonly object[], vault = 'a', lang = 'b') =>
    freezeHostArmIdentity({
      ...{ kind: 'attested', domain: h('d') },
      negotiation: [{ name: 'accept-language', valueHmac: h(lang) }],
      principal: { kind: 'persona', handle: 'owner', tenant: 't', vaultAtomHmacs: [h(vault)] },
      atoms: [
        {
          ...{ carrier: 'cookie', name: 'sid', valueHmac: h(vault) },
          source: { kind: 'persona_vault', persona: 'owner' },
        },
        ...jar,
      ],
    })
  const base = arm([cookie('x', '1')])

  it('names introduced and replaced jar cookies, and nothing else', () => {
    assert.equal(base.kind, 'attested')
    assert.equal(jarDriftOf(base, arm([cookie('x', '1'), cookie('y', '2')])), 'introduced')
    assert.equal(jarDriftOf(base, arm([cookie('x', '2')])), 'replaced')
    assert.equal(jarDriftOf(base, arm([])), 'replaced')
    assert.equal(jarDriftOf(base, base), 'other')
    assert.equal(jarDriftOf(base, arm([cookie('x', '2')], 'c')), 'other', 'vault credential moved')
    assert.equal(jarDriftOf(base, arm([cookie('x', '2')], 'a', 'c')), 'other', 'negotiation moved')
    const unattested = freezeHostArmIdentity({ kind: 'unattested', reason: 'fact_log_unbound' })
    assert.equal(jarDriftOf(base, unattested), 'other')
  })
})
