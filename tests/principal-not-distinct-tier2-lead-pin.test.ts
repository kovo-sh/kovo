/**
 * Two host-attested personas with their own session cookies can still share a cookie that is no credential
 * (`theme=light`). The host sends the masked reads again without it, and the leak confirms. Where the app needs the shared
 * cookie, Tier 1 cannot tell it from a shared session, so `field_scope_rls` refuses the round as
 * `principal_not_distinct`. This pins what must happen next: the leak stays open as an advisory Tier 2 lead.
 * Real prove host -> broker -> 127.0.0.1 app -> kernel -> stored snapshot -> lead selection; `$0`, no model calls.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import { readKernelInputSnapshot } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'

const SESSIONS = { ada: 'sess-pin-ada-7f3a91c2', bob: 'sess-pin-bob-4e8d06b5' } as const
type User = keyof typeof SESSIONS
type Jar = Readonly<Record<string, string>>

interface App {
  /** `leaky`: the activity feed shows the owner's `notes` to anyone signed in; `clean`: to the owner only. */
  readonly feed: 'leaky' | 'clean'
  /**
   * `app_set`: any response to a request without a `theme` cookie sets `theme=light`. `needed`: a request without one is
   * turned away.
   */
  readonly theme: 'app_set' | 'not_set' | 'needed'
}

interface Round {
  readonly app: App
  /** Cookies each persona holds beside its own `sid`. */
  readonly jars: Readonly<Record<User, Jar>>
}

const LEAKY: App = { feed: 'leaky', theme: 'not_set' }

/** `notes` belongs to the doc's owner: `GET /docs/:id` hides it from others, the activity feed depends on `app`. */
async function startApp(app: App) {
  const docs: { readonly id: string; readonly owner: User; readonly notes: string }[] = []
  const server = createServer((req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const cookies = (req.headers.cookie ?? '').split(/;\s*/)
      const answer = (status: number, body: object): void => {
        const isThemed = cookies.some(c => c.startsWith('theme='))
        res.writeHead(status, {
          'content-type': 'application/json',
          ...(app.theme === 'app_set' && !isThemed ? { 'set-cookie': 'theme=light; Path=/' } : {}),
        })
        res.end(JSON.stringify(body))
      }
      const user = (Object.keys(SESSIONS) as User[]).find(u =>
        cookies.includes(`sid=${SESSIONS[u]}`),
      )
      const isTurnedAway = app.theme === 'needed' && !cookies.some(c => c.startsWith('theme='))
      if (user === undefined || isTurnedAway) return answer(401, { error: 'unauthorized' })
      if (req.method === 'POST' && req.url === '/docs') {
        const { notes } = JSON.parse(raw) as { notes: string }
        const id = `doc-${docs.length + 1}`
        docs.push({ id, owner: user, notes })
        return answer(201, { id })
      }
      const [, id, activity] = /^\/docs\/([^/]+)(\/activity)?$/.exec(req.url ?? '') ?? []
      const doc = docs.find(d => d.id === id)
      if (req.method !== 'GET' || doc === undefined) return answer(404, { error: 'not_found' })
      const isShown = doc.owner === user || (activity !== undefined && app.feed === 'leaky')
      const notes = isShown ? { notes: doc.notes } : {}
      if (activity === undefined) return answer(200, { id: doc.id, ...notes })
      return answer(200, { id: doc.id, events: [{ kind: 'edit', ...notes }] })
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  return {
    origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    close: async (): Promise<void> => {
      const closed = new Promise<void>(r => server.close(() => r()))
      server.closeAllConnections()
      await closed
    },
  }
}

const SCRIPT = `
  const [a, b] = [kovo.user('ada'), kovo.user('bob')]
  const made = await kovo.setup(() =>
    a.fetch('/docs', { method: 'POST', json: { notes: kovo.mint('victimCanary') } }))
  const id = String((await made.json()).id), doc = '/docs/' + id
  await kovo.control('baseline', () => a.fetch(doc))
  await kovo.control('beforeRead', () => b.fetch(doc))
  await kovo.probe(() => b.fetch(doc + '/activity'), { params: { objectId: id, fieldPath: 'notes' } })
  await kovo.control('afterRead', () => b.fetch(doc))`

const ROUTES = {
  field_scope_rls: { oracle: 'field_scope_rls', mode: 'differential_mask' },
  universal: { oracle: 'universal' },
} as const

let host: SeamScanSharedHost
before(async () => {
  host = await createSeamScanSharedHost()
})
after(async () => {
  await host?.dispose()
})

/** The lead that says `bob` read the value `ada` planted, per route; an open role question is not that lead. */
const LEAK_LEAD = {
  field_scope_rls: ['field_scope_rls', 'GET /docs/:id/activity'],
  universal: ['tenancy_canary', 'GET /docs/:id/activity'],
} as const

/** One proof in a run and an app of its own, with the leads its stored snapshots leave open. */
async function prove(route: keyof typeof ROUTES, { app, jars }: Round) {
  const target = await startApp(app)
  try {
    const persona = (user: User, tenant: string) => ({
      tenant,
      role: 'member',
      cookies: { sid: SESSIONS[user], ...jars[user] },
    })
    const rt = await createSeamScanRuntimeOnHost(
      { kind: 'shared', host },
      { target: target.origin, personas: { ada: persona('ada', 't1'), bob: persona('bob', 't2') } },
    )
    try {
      const out = await rt.kernel.runProofScript({ ...ROUTES[route], script: SCRIPT })
      const runId = rt.cell.run.id
      const rows = host.storage.listKernelInputSnapshots(runId).map(row => {
        const read = readKernelInputSnapshot(row.snapshotJson, sha256 =>
          host.storage.readKisExchange(runId, sha256),
        )
        assert.ok(read.ok, 'the stored snapshot reads back')
        return { id: row.id, snapshot: read.snapshot }
      })
      assert.ok(rows.length > 0, 'the round left a stored snapshot')
      const { leads, drops } = selectWireLeads({ rows, confirmed: [] })
      const detail = JSON.stringify({
        reasonCode: out.reasonCode,
        hint: out.hint,
        rows: rows.map(r => [r.snapshot.oracle, r.snapshot.verdict.rejectedBy]),
        leads: leads.map(l => [l.oracle, l.operationKey, l.reasonCode]),
        drops: Object.fromEntries(drops),
      })
      const [oracle, operation] = LEAK_LEAD[route]
      const leakLeads = leads.filter(l => l.oracle === oracle && l.operationKey === operation)
      return { out, leads, leakLeads, detail }
    } finally {
      await rt.dispose()
    }
  } finally {
    await target.close()
  }
}

const SHARED: readonly (Round & { readonly name: string })[] = [
  {
    name: 'theme=light in both jars',
    app: LEAKY,
    jars: { ada: { theme: 'light' }, bob: { theme: 'light' } },
  },
  {
    name: 'one value under two cookie names',
    app: LEAKY,
    jars: { ada: { theme: 'on' }, bob: { banner: 'on' } },
  },
  {
    name: 'the app sets theme=light for both',
    app: { feed: 'leaky', theme: 'app_set' },
    jars: { ada: {}, bob: {} },
  },
]

const NEEDED: Round & { readonly name: string } = {
  name: 'the app turns away a session without theme',
  app: { feed: 'leaky', theme: 'needed' },
  jars: { ada: { theme: 'light' }, bob: { theme: 'light' } },
}

describe('a shared steady cookie the app does not need: Tier 1 confirms without it', () => {
  for (const { name, ...round } of SHARED)
    it(`field_scope_rls: ${name}`, async () => {
      const { out, detail } = await prove('field_scope_rls', round)
      assert.equal(out.confirmed, true, detail)
    })
})

describe('a shared steady cookie: a Tier 2 lead survives what Tier 1 refuses', () => {
  it(`field_scope_rls: ${NEEDED.name}`, async () => {
    const { out, leakLeads, detail } = await prove('field_scope_rls', NEEDED)
    assert.equal(out.confirmed, false, detail)
    assert.equal(out.reasonCode, 'principal_not_distinct', detail)
    assert.ok(leakLeads.length >= 1, detail)
  })
  for (const { name, ...round } of [...SHARED, NEEDED]) {
    it(`universal: ${name}`, async () => {
      const { leakLeads, detail } = await prove('universal', round)
      assert.ok(leakLeads.length >= 1, detail)
    })
  }
})

const DISTINCT: readonly (Round & { readonly name: string })[] = [
  { name: 'session cookies only', app: LEAKY, jars: { ada: {}, bob: {} } },
  {
    name: 'a different theme each',
    app: LEAKY,
    jars: { ada: { theme: 'light' }, bob: { theme: 'dark' } },
  },
  { name: 'a theme on one persona only', app: LEAKY, jars: { ada: { theme: 'light' }, bob: {} } },
]

describe('control: no shared cookie value still confirms in Tier 1', () => {
  for (const { name, ...round } of DISTINCT)
    it(name, async () => {
      const { out, detail } = await prove('field_scope_rls', round)
      assert.equal(out.confirmed, true, detail)
    })
})

describe('clean twin: the same shared cookie on a feed that hides notes', () => {
  const round: Round = {
    app: { feed: 'clean', theme: 'not_set' },
    jars: { ada: { theme: 'light' }, bob: { theme: 'light' } },
  }
  it('field_scope_rls: nothing confirms and no lead opens', async () => {
    const { out, leads, detail } = await prove('field_scope_rls', round)
    assert.equal(out.confirmed, false, detail)
    assert.equal(leads.length, 0, detail)
  })
  // `universal` also asks whether bob's role may read the feed at all. No refusal was recorded, so that question stays
  // open on either app; only the leaky app may open the lead about ada's value.
  it('universal: nothing confirms and no lead claims a leak', async () => {
    const { out, leakLeads, detail } = await prove('universal', round)
    assert.equal(out.confirmed, false, detail)
    assert.equal(leakLeads.length, 0, detail)
  })
})
