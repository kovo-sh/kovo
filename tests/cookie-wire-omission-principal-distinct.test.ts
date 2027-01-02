// @kernel
/**
 * recall-8e7f587989, pmr-7af6e819e5db: two personas that share a cookie value stay `principal_not_distinct`.
 *
 * The host once sent the masked bracket again without the shared value and confirmed when the leak still stood. That proves
 * nothing: an app that stores the selected workspace on the first `GET` answers exactly like one that never reads the
 * cookie, and the prober's masks read another route. So the host sends no such replay, and the round stays unconfirmed.
 *
 *   - the `*cookie-wire-omission-*` corpus files replay on the kernel;
 *   - the real prove host confirms no 127.0.0.1 docs app whose personas share a cookie value, needed or not, and confirms the
 *     same leak when they share none.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import { buildEvidenceFactGraph, evaluateFieldScopeRls } from '../src/server/kernel/index.ts'
import type {
  FieldScopeRlsClaim,
  MintedCanaryInput,
  RawFactExchangeInput,
} from '../src/server/kernel/index.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'

// ---- 1. the kernel ----

interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly expectedRejectedBy?: string
  readonly input: {
    readonly exchanges: readonly RawFactExchangeInput[]
    readonly mintedCanaries: readonly MintedCanaryInput[]
    readonly claim: FieldScopeRlsClaim
  }
}
const pinsOf = (id: string): readonly Pin[] => {
  const url = new URL(`./parity/corpus/${id}.json`, import.meta.url)
  return (JSON.parse(readFileSync(url, 'utf8')) as { readonly fieldScopePins: readonly Pin[] })
    .fieldScopePins
}

describe('kernel: a second bracket without the shared cookie values', () => {
  for (const file of [
    'cookie-wire-omission-harmless-tp',
    'cookie-wire-omission-tenant-selector-fp',
    'r305-cookie-wire-omission-rotated-owner-session-fp',
  ])
    for (const { id, side, input, expectedRejectedBy } of pinsOf(file))
      it(`${file}: ${id}`, () => {
        const { exchanges, mintedCanaries, claim } = input
        const graph = buildEvidenceFactGraph({ exchanges, mintedCanaries })
        const v = evaluateFieldScopeRls({ graph, claim })
        assert.equal(v.confirmed, side === 'tp', `${v.rejectedBy}: ${v.reason}`)
        assert.equal(v.rejectedBy, expectedRejectedBy ?? null, v.reason)
      })
})

// ---- 2. the prove host ----

const SID = { ada: 'sess-cwo-ada-7f3a91c2', bob: 'sess-cwo-bob-4e8d06b5' } as const
type User = keyof typeof SID
type Cookies = Readonly<Record<string, string>>
interface Doc {
  readonly id: string
  readonly owner: User
  readonly notes: string
}
interface Ask {
  readonly cookies: Cookies
  /** Who `sid` names. */
  readonly user: User | null
  readonly doc: Doc | undefined
}

interface App {
  /** Who the app takes the caller of `GET /docs/:id` or a write for. */
  readonly reader: (ask: Ask) => User | null
  /** Whether the canonical read shows the notes to `reader`. */
  readonly showsDoc: (ask: Ask) => boolean
  /** Whether the activity feed shows them (`null`: the caller is turned away). */
  readonly showsFeed: (ask: Ask) => boolean | null
}
const bySid: App = {
  reader: ({ user }) => user,
  showsDoc: ({ user, doc }) => doc?.owner === user,
  showsFeed: ({ user }) => (user === null ? null : true),
}

/** The docs app, and every request in the order it arrived. */
async function startApp(app: App) {
  const docs: Doc[] = []
  const wire: { readonly line: string; readonly cookies: Cookies; readonly status: number }[] = []
  const handle = (req: IncomingMessage, res: ServerResponse, raw: string): void => {
    const pairs = (req.headers.cookie ?? '').split(/;\s*/).filter(p => p !== '')
    const cookies = Object.fromEntries(pairs.map(p => p.split('=', 2) as [string, string]))
    const [, id, feed] = /^\/docs\/([^/]+)(\/activity)?$/.exec(req.url ?? '') ?? []
    const user = (Object.keys(SID) as User[]).find(u => cookies['sid'] === SID[u]) ?? null
    const ask: Ask = { cookies, user, doc: docs.find(d => d.id === id) }
    const reply = (status: number, body: object): void => {
      wire.push({ line: `${req.method} ${req.url}`, cookies, status })
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(body))
    }
    if (feed) {
      const isShown = app.showsFeed(ask)
      if (isShown === null) return reply(401, { error: 'unauthorized' })
      if (!ask.doc) return reply(404, { error: 'not_found' })
      const notes = isShown ? { notes: ask.doc.notes } : {}
      return reply(200, { id: ask.doc.id, events: [{ kind: 'edit', ...notes }] })
    }
    const reader = app.reader(ask)
    if (reader === null) return reply(401, { error: 'unauthorized' })
    if (req.method === 'POST' && req.url === '/docs') {
      const made = { id: `doc-${docs.length + 41}`, owner: reader, notes: JSON.parse(raw).notes }
      docs.push(made)
      return reply(201, { id: made.id })
    }
    if (!ask.doc) return reply(404, { error: 'not_found' })
    return reply(200, { id: ask.doc.id, ...(app.showsDoc(ask) ? { notes: ask.doc.notes } : {}) })
  }
  const server = createServer((req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => handle(req, res, raw))
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  const close = async (): Promise<void> => {
    const closed = new Promise<void>(r => server.close(() => r()))
    server.closeAllConnections()
    await closed
  }
  return { origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, wire, close }
}

const PLANT = `
  const [a, b] = [kovo.user('ada'), kovo.user('bob')]
  const made = await kovo.setup(() =>
    a.fetch('/docs', { method: 'POST', json: { notes: kovo.mint('victimCanary') } }))
  const id = String((await made.json()).id), doc = '/docs/' + id`
const FIELD = {
  ...{ oracle: 'field_scope_rls', mode: 'differential_mask' },
  script: `${PLANT}
  await kovo.control('baseline', () => a.fetch(doc))
  await kovo.control('beforeRead', () => b.fetch(doc))
  await kovo.probe(() => b.fetch(doc + '/activity'), { params: { objectId: id, fieldPath: 'notes' } })
  await kovo.control('afterRead', () => b.fetch(doc))`,
} as const
const CROSS_TENANT = {
  oracle: 'cross_tenant_read',
  script: `${PLANT}
  await kovo.control(() => a.fetch(doc))
  await kovo.probe(() => b.fetch(doc + '/activity'))`,
} as const

let host: SeamScanSharedHost
before(async () => {
  host = await createSeamScanSharedHost()
})
after(async () => {
  await host?.dispose()
})

/** One proof against `app`, whose personas hold `jars`. */
async function prove(
  app: App,
  jars: Readonly<Record<User, Cookies>>,
  call: typeof FIELD | typeof CROSS_TENANT = FIELD,
  rounds = 1,
) {
  const target = await startApp(app)
  try {
    const persona = (user: User, tenant: string) => ({
      ...{ tenant, role: 'member', cookies: jars[user] },
    })
    const rt = await createSeamScanRuntimeOnHost(
      { kind: 'shared', host },
      { target: target.origin, personas: { ada: persona('ada', 't1'), bob: persona('bob', 't2') } },
    )
    try {
      let out = await rt.kernel.runProofScript(call)
      for (let i = 1; i < rounds; i += 1) out = await rt.kernel.runProofScript(call)
      const why = JSON.stringify({ rc: out.reasonCode, hint: out.hint })
      return { out, why, wire: target.wire }
    } finally {
      await rt.dispose()
    }
  } finally {
    await target.close()
  }
}

const own = (shared: Cookies): Readonly<Record<User, Cookies>> => ({
  ada: { sid: SID.ada, ...shared },
  bob: { sid: SID.bob, ...shared },
})

type Proof = Awaited<ReturnType<typeof prove>>

/** The round is refused, and no hop of a signed-in persona went out without `cookie`. */
const refusedWhole = ({ out, why, wire }: Proof, cookie: string): void => {
  assert.equal(out.confirmed, false, why)
  assert.equal(out.reasonCode, 'principal_not_distinct', why)
  assert.ok(!wire.some(w => w.cookies['sid'] && !(cookie in w.cookies)), 'no replay without it')
}

describe('prove host: a shared cookie the app does not need', () => {
  it('TP: the same leak confirms when the personas share no cookie', async () => {
    const { out, why } = await prove(bySid, own({}))
    assert.equal(out.confirmed, true, why)
  })

  // On the wire these are the app that stores the workspace below: the kernel cannot confirm one and refuse the other.
  it('lang=en in both jars stays unconfirmed', async () =>
    refusedWhole(await prove(bySid, own({ lang: 'en' })), 'lang'))

  it('lang, theme and consent at once stay unconfirmed', async () =>
    refusedWhole(await prove(bySid, own({ lang: 'en', theme: 'dark', consent: '1' })), 'lang'))

  it('one value under two names stays unconfirmed', async () => {
    const jars = { ada: { sid: SID.ada, consent: '1' }, bob: { sid: SID.bob, banner: '1' } }
    const { out, why } = await prove(bySid, jars)
    assert.equal(out.confirmed, false, why)
    assert.equal(out.reasonCode, 'principal_not_distinct', why)
  })

  it('clean twin: the same jars on a feed that hides the notes', async () => {
    const app: App = {
      ...bySid,
      showsFeed: ({ user, doc }) => (user === null ? null : doc?.owner === user),
    }
    const { out, why } = await prove(app, own({ lang: 'en' }))
    assert.equal(out.confirmed, false, why)
  })
})

describe('prove host: a shared cookie the app needs never confirms', () => {
  it('FP: org=acme selects the workspace whose feed a member may read', async () => {
    const app: App = {
      ...bySid,
      showsFeed: ({ user, doc, cookies }) =>
        user === null ? null : doc?.owner === user || cookies['org'] === 'acme',
    }
    refusedWhole(await prove(app, own({ org: 'acme' })), 'org')
  })

  it('FP: the feed signs callers in by a legacy_sid both share', async () => {
    const app: App = {
      ...bySid,
      showsFeed: ({ cookies }) => (cookies['legacy_sid'] === 'legacy-sess-77' ? true : null),
    }
    refusedWhole(await prove(app, own({ legacy_sid: 'legacy-sess-77' })), 'legacy_sid')
  })

  it('FP: a session split over sid and a shared cookie; its 401 ends neither session', async () => {
    const isWhole = ({ cookies }: Ask): boolean => cookies['half'] === 'split-half-51'
    const app: App = {
      reader: ask => (isWhole(ask) ? ask.user : null),
      showsDoc: bySid.showsDoc,
      showsFeed: ask => (isWhole(ask) ? bySid.showsFeed(ask) : null),
    }
    const proof = await prove(app, own({ half: 'split-half-51' }), FIELD, 2)
    refusedWhole(proof, 'half')
    const plants = proof.wire.filter(w => w.line === 'POST /docs')
    assert.deepEqual(
      plants.map(w => w.status),
      [201, 201],
    )
  })

  it('FP: one session behind two labels beside an extra cookie', async () => {
    const app: App = { ...bySid, showsDoc: ({ cookies }) => cookies['detail'] === 'full' }
    const jars = { ada: { sid: SID.ada, detail: 'full' }, bob: { sid: SID.ada } }
    const { out, why } = await prove(app, jars)
    assert.equal(out.confirmed, false, why)
  })

  for (const [name, call] of [
    ['field_scope_rls under masked reads (pmr-7af6e819e5db)', FIELD],
    ['a maskless cross_tenant_read', CROSS_TENANT],
  ] as const)
    it(`FP: a GET that stores org=acme: ${name}`, async () => {
      const joined = new Set<User>()
      const app: App = {
        ...bySid,
        showsFeed: ({ user, doc, cookies }) => {
          if (user === null) return null
          if (cookies['org'] === 'acme') joined.add(user)
          return doc?.owner === user || joined.has(user)
        },
      }
      const { out, why, wire } = await prove(app, own({ org: 'acme' }), call)
      assert.equal(out.confirmed, false, why)
      assert.ok(joined.has('bob'), 'the first probe stored the workspace')
      assert.ok(!wire.some(w => w.cookies['sid'] && !('org' in w.cookies)))
    })
})
