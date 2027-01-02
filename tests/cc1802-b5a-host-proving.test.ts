/**
 * Three host proving gaps (Rung 1, `$0`, loopback; the untouched kernel judges every end-to-end verdict):
 *   - an owner who read the source twice before the export still pins `sourceReadBefore` (its latest read);
 *   - a guarded sibling create that answers with a redirect to its new object is replayed as a guard witness, like a
 *     JSON one; a sign-out or a bulk action is never replayed;
 *   - a target with one tenant arms the DB row-insert bracket with a low-privilege colleague as the outsider.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, before, describe, it, type TestContext } from 'node:test'
import { ledgerArmsOf } from '../src/server/verify/coding-prove/prove-exported-artifact-ledger-arms.ts'
import { listenDisposable } from './helpers/disposable.ts'
import {
  mediaUploadProveHost,
  type MediaUploadSetting,
  type MediaUploadVariant,
} from './helpers/media-upload-prove-host.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'

const ORIGIN = 'http://127.0.0.1:4310'

describe('repeated source reads before an export', () => {
  const armsOf = (...ops: string[]) => {
    const exchanges = ops.map((op, seq) => {
      const [method = '', pathAndQuery = '', actorPersona = 'owner'] = op.split(' ')
      return {
        ...{ exchangeId: `x${seq}`, seq, origin: ORIGIN, method, pathAndQuery, actorPersona },
        ...{ responseBody: '', responseHeaders: {} },
      }
    })
    const proveCalls = [{ setup: 'x0', probe: `x${ops.length - 1}` }]
    const source = { exchanges, proveCalls, settleSeries: [] }
    const arms = ledgerArmsOf(source as unknown as Parameters<typeof ledgerArmsOf>[0])
    return arms.kind === 'gap'
      ? `${arms.role}:${arms.count}`
      : [arms.sourceReadBefore, arms.exportTrigger, arms.sourceReadAfter].map(e => e.exchangeId)
  }
  const POLLED = ['GET /j', 'GET /j', 'GET /r', 'GET /f anonymous']

  it('TP: the latest identical read is the source read, for a write and for a safe export', () => {
    for (const exported of ['POST /x', 'GET /x'])
      assert.deepEqual(
        armsOf('PUT /r', 'GET /r', 'GET /r', 'GET /r', exported, ...POLLED),
        ['x3', 'x4', 'x7'],
        exported,
      )
  })

  it('fail closed: two different reads, or another query of one path, pin no source', () => {
    for (const other of ['GET /s', 'GET /r?page=2', 'HEAD /r'])
      assert.equal(
        armsOf('PUT /r', 'GET /r', other, 'POST /x', ...POLLED),
        'sourceReadBefore:2',
        other,
      )
    assert.equal(
      armsOf('PUT /r', 'GET /r', 'GET /r', 'GET /x', 'GET /y', ...POLLED),
      'exportTrigger:2',
    )
  })

  it('fail closed: a source read repeated after the export still pins no after-read', () => {
    assert.equal(
      armsOf('PUT /r', 'GET /r', 'GET /r', 'POST /x', 'GET /r', ...POLLED),
      'sourceReadAfter:2',
    )
  })
})

describe('the guarded siblings the host replays', { concurrency: true }, () => {
  let shared: SeamScanSharedHost
  before(async () => {
    shared = await createSeamScanSharedHost()
  })
  after(async () => await shared.dispose())

  /** How a write answers once it is let in. */
  interface Answer {
    readonly status: number
    readonly location?: string
    readonly body?: string
  }
  const PRG: Answer = { status: 303, location: '/admin/ops/groups/42' }

  /**
   * An admin area whose anonymous callers may post a notice (the flaw) and, when `isGuarded`, nothing else. The owner
   * posts once to every route of `siblings`, then the anonymous probe lands. `replays`: what the app received on those
   * sibling routes after the owner's own posts.
   */
  const prove = async (
    t: TestContext,
    isGuarded: boolean,
    siblings: Readonly<Record<string, Answer>>,
  ) => {
    const notices: { id: string; body: string }[] = []
    const seen: string[] = []
    const handle = (req: IncomingMessage, res: ServerResponse, raw: string): void => {
      const send = ({ status, location, body = '{}' }: Answer): void => {
        const type = body.startsWith('<') ? 'text/html' : 'application/json'
        res.writeHead(status, {
          'content-type': type,
          ...(location === undefined ? {} : { location }),
        })
        res.end(body)
      }
      const isOwner = req.headers['x-session'] === 'tok-a'
      const name = new URL(req.url ?? '/', 'http://loopback').pathname.replace('/admin/ops/', '')
      const isPost = req.method === 'POST'
      const sibling = siblings[name]
      if (sibling !== undefined && isPost) seen.push(`${isOwner ? 'owner' : 'anonymous'} ${name}`)
      const isOpen = isPost && (name === 'notices' || (sibling !== undefined && !isGuarded))
      if (!isOwner && !isOpen) return send({ status: 302, location: '/login' })
      if (sibling !== undefined) return send(sibling)
      if (name !== 'notices') return send({ status: 404 })
      if (!isPost) return send({ status: 200, body: JSON.stringify({ notices }) })
      notices.push({ id: randomUUID(), body: new URLSearchParams(raw).get('body') ?? '' })
      send({ status: 303, location: '/admin/ops/notices?saved=1' })
    }
    const { origin } = await listenDisposable(t, (req, res) => {
      const chunks: Buffer[] = []
      req.on('data', c => chunks.push(c as Buffer))
      req.on('end', () => handle(req, res, Buffer.concat(chunks).toString('utf8')))
    })
    const names = Object.keys(siblings)
    const rt = await createSeamScanRuntimeOnHost(
      { kind: 'shared', host: shared },
      {
        target: origin,
        personas: {
          owner: { headers: { 'x-session': 'tok-a' }, tenant: 'tenant-a', role: 'admin' },
        },
      },
    )
    t.after(() => rt.dispose())
    const out = await rt.kernel.runProofScript({
      oracle: 'missing_authentication',
      script: `
const owner = kovo.user('owner')
const post = (who, name, body) => who.fetch('/admin/ops/' + name, { method: 'POST', form: { body } })
await owner.fetch('/admin/ops/notices')
await owner.fetch('/admin/ops/notices?saved=1')
for (const name of ${JSON.stringify(names)}) await post(owner, name, 'n')
await post(owner, 'notices', 'own')
const canary = kovo.mint('victimCanary')
await kovo.probe(() => post(kovo.users.anon, 'notices', canary))
await owner.fetch('/admin/ops/notices?saved=1')
`,
    })
    const guards = Object.entries(rt.counters())
      .filter(([name]) => name.includes('missing_auth.guard.'))
      .reduce((sum, [, n]) => sum + n, 0)
    const debug = JSON.stringify([out.confirmed, out.reasonCode, out.hint, seen])
    assert.deepEqual(
      seen.slice(0, names.length),
      names.map(name => `owner ${name}`),
      debug,
    )
    return { out, guards, replays: seen.slice(names.length), debug }
  }

  it('TP: a create that redirects to its new object is replayed as the guard witness', async t => {
    const { guards, replays, debug } = await prove(t, true, { groups: PRG })
    assert.deepEqual(replays, ['anonymous groups', 'owner groups'], debug)
    assert.ok(guards > 0, debug)
  })

  it('TP: a 201 page without a JSON id is a create, tried before a redirected one -> CONFIRMED', async t => {
    const teams = { status: 201, body: '<p>created</p>' }
    const { out, guards, replays, debug } = await prove(t, true, { groups: PRG, teams })
    // A confirmed claim runs the whole script once more: only the first round is read here.
    assert.deepEqual(replays.slice(0, 2), ['anonymous teams', 'owner teams'], debug)
    assert.ok(!replays.includes('anonymous groups'), debug)
    assert.ok(guards > 0, debug)
    assert.equal(out.confirmed, true, debug)
  })

  it('clean twin: siblings open to everyone guard nothing (0 FP)', async t => {
    const { out, guards, replays, debug } = await prove(t, false, { groups: PRG })
    assert.deepEqual(replays, ['anonymous groups'], debug)
    assert.equal(guards, 0, debug)
    assert.equal(out.confirmed, false, debug)
  })

  it('a write that states no created object is never replayed', async t => {
    const { out, guards, replays, debug } = await prove(t, true, {
      signout: { status: 303, location: '/' },
      purge: { status: 302, location: '/admin/ops/purge?done=1' },
      session: { status: 302, location: '/login' },
      toggle: { status: 200, body: '{"ok":true}' },
    })
    assert.deepEqual(replays, [], debug)
    assert.equal(guards, 0, debug)
    assert.equal(out.confirmed, false, debug)
  })
})

describe('the DB row-insert bracket of a target with one tenant', { concurrency: true }, () => {
  const SCRIPT = `
const upload = who => kovo.user(who).fetch('/api/w/w1/media/upload', { method: 'POST', multipart: [
  { name: 'file', filename: 'scan.txt', contentType: 'text/plain', value: 'page one of two' },
] })
await kovo.control(() => upload('owner'))
await kovo.users.anon.fetch('/api/w/w1/media/folders', { method: 'POST', json: { name: 'inbox' } })
await kovo.user('owner').fetch('/api/w/w1/media')
await kovo.probe(() => upload('anonymous'))
`
  const run = async (
    t: TestContext,
    variant: MediaUploadVariant,
    folderReply: MediaUploadSetting['folderReply'],
  ) => {
    const setting = { roster: 'one_tenant', folderReply } as const
    const { host, counters } = await mediaUploadProveHost(t, variant, 'plain', setting)
    const out = await host.runProofScript({ oracle: 'missing_authentication', script: SCRIPT })
    const inserts = [...counters].filter(([k]) => k.includes('db_row_insert'))
    const count = (name: string) => counters.get(`coding_prove.db_row_insert.${name}`) ?? 0
    return { out, count, inserts, debug: JSON.stringify([out.reasonCode, inserts]) }
  }

  it('TP: the viewer (never the admin, who may read) is the refused outsider -> CONFIRMED', async t => {
    const { out, count, debug } = await run(t, 'vulnerable', 'created')
    assert.equal(out.confirmed, true, debug)
    assert.match(JSON.stringify(out.receipt), /"plane":"db_row_insert"/, debug)
    assert.ok(count('confirmed') > 0, debug)
  })

  it('a guarded sibling that answers with a redirect arms the bracket and reaches the kernel', async t => {
    const { inserts, count, debug } = await run(t, 'vulnerable', 'post_redirect_get')
    assert.ok(count('read.complete') >= 7, debug)
    assert.ok(!inserts.some(([k]) => k.includes('.unarmed.')), debug)
    assert.ok(
      inserts.some(([k]) => /\.(?:confirmed|vetoed\..+)$/.test(k)),
      debug,
    )
  })

  for (const [variant, code] of [
    ['public_library', 'db_row_insert_readback_public'],
    ['guard_unproven', 'db_row_insert_sibling_guard_unproven'],
    ['quarantine_only', 'db_row_insert_noise_table'],
  ] as const)
    it(`clean twin ${code} rejects (0 FP)`, async t => {
      const { out, count, debug } = await run(t, variant, 'created')
      assert.equal(out.confirmed, false, debug)
      assert.equal(count('confirmed'), 0, debug)
      assert.ok(count(`vetoed.${code}`) > 0, debug)
    })
})
