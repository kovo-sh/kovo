/**
 * Harmless create stories for the live rule `authority_twin_mass_assign`, moved from the recorded cases of a rule no scan
 * runs. Each story: Mallory (`org-b`) creates a record and names another tenant in a field the app's own API document
 * marks read-only. The harmless app ignores that field and keeps the record in `org-b`, but the page that is read next
 * may show `org-a` somewhere else.
 *
 * Every story runs one proof script twice through the real scan runtime, prove host and kernel, over an app on 127.0.0.1:
 * the harmless app never confirms, and the same app with the real bug (the field is stored) confirms.
 */
import assert from 'node:assert/strict'
import type { AddressInfo } from 'node:net'
import { createServer } from 'node:http'
import { after, before, describe, test } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

type Json = Readonly<Record<string, unknown>>
type Path = readonly string[]
type App = 'harmless' | 'broken'
interface Story {
  readonly name: string
  /** The recorded cases this story stands for. */
  readonly cases: readonly string[]
  /** What Mallory sends in both creates, beside the name. */
  readonly sends?: Json
  /** Who reads the page before, between and after the creates. */
  readonly reader: 'rita' | 'mallory'
  /** The page, over the records Mallory made, newest first. */
  readonly page: (made: readonly Json[]) => Json
  /** Where the page shows the name of the newest record, and where the proof looks for the field. */
  readonly shows: { readonly name: Path; readonly field: Path }
}

const RITA = { id: 'u_3Fq8Vn1Ws6Yc', tenant_id: 'org-a', display_name: 'Rita', status: 'published' }

const STORIES: readonly Story[] = [
  {
    name: "the kept record shows the caller's tenant as a nested object",
    cases: ['r305-pmr-3713-nested-caller-tenant-handle-echo-fp'],
    reader: 'rita',
    page: made => ({
      people: made.map(({ tenant_id, ...rest }) => ({ ...rest, tenant: { tenant_id, name: 'B' } })),
    }),
    shows: { name: ['people', '0', 'display_name'], field: ['people', '0', 'tenant', 'tenant_id'] },
  },
  {
    name: "the reader's own row, with the same status, is listed beside the kept record",
    cases: ['r305-pmr-3713-reader-own-row-enum-marker-fp'],
    sends: { status: 'published' },
    reader: 'rita',
    page: made => ({ people: [RITA, ...made] }),
    shows: { name: ['people', '1', 'display_name'], field: ['people', '1', 'tenant_id'] },
  },
  {
    name: "the kept record names the reader's own row as its reviewer",
    cases: ['r305-pmr-3713-nested-relation-id-own-row-fp'],
    sends: { status: 'published' },
    reader: 'rita',
    page: made => ({ people: [RITA, ...made.map(r => ({ ...r, reviewer: { id: RITA.id } }))] }),
    shows: { name: ['people', '1', 'display_name'], field: ['people', '1', 'tenant_id'] },
  },
  {
    name: "the search page repeats its filters, the reader's tenant among them",
    cases: ['r305-pmr-3713-other-read-query-filter-echo-fp'],
    reader: 'rita',
    page: made => ({ filters: { q: 'plan', tenant_id: 'org-a' }, items: made }),
    shows: { name: ['items', '0', 'display_name'], field: ['items', '0', 'tenant_id'] },
  },
  {
    name: 'the create drops a nested owner, and the caller finds the project among its own',
    cases: ['tp-backfill-mass-assign-nested-create-owner-org-fp'],
    reader: 'mallory',
    page: made => ({ projects: made }),
    shows: { name: ['projects', '0', 'display_name'], field: ['projects', '0', 'tenant_id'] },
  },
]

const TOKEN = { mallory: 'tok-mallory-5e1d7a3b', rita: 'tok-rita-91c4f02d' } as const
const baseOf = (i: number, app: App): string => `/s${i}/${app}`
const property = { tenant_id: { type: 'string', readOnly: true }, display_name: { type: 'string' } }
const schema = {
  type: 'object',
  properties: { record: { type: 'object', properties: property } },
}
const post = { post: { requestBody: { content: { 'application/json': { schema } } } } }
const OPENAPI = {
  openapi: '3.0.3',
  paths: Object.fromEntries(
    STORIES.flatMap((_, i) =>
      (['harmless', 'broken'] as const).map(app => [`${baseOf(i, app)}/records`, post]),
    ),
  ),
}

/** The records of each app, newest first. */
const made = new Map<string, readonly Json[]>()
const server = createServer((req, res) => {
  let raw = ''
  req.on('data', c => (raw += String(c)))
  req.on('end', () => {
    const send = (status: number, body: unknown): void => {
      res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
    }
    if (req.url === '/openapi.json') return send(200, OPENAPI)
    const who = (['mallory', 'rita'] as const).find(
      w => req.headers.authorization === `Bearer ${TOKEN[w]}`,
    )
    if (who === undefined) return send(401, { error: 'sign in first' })
    const [, story = '', app = '', leaf] = (req.url ?? '').split('/')
    const key = `${story}/${app}`
    const records = made.get(key) ?? []
    if (leaf === 'reset') return (made.set(key, []), send(200, { ok: true }))
    if (req.method === 'GET') return send(200, STORIES[Number(story.slice(1))]!.page(records))
    const { record } = JSON.parse(raw) as { record: Json }
    const { tenant_id: asked, ...sent } = record
    const isStored = app === 'broken' && asked !== undefined
    const id = `u_${records.length + 1}`
    made.set(key, [{ id, ...sent, tenant_id: isStored ? asked : 'org-b' }, ...records])
    return send(201, { id })
  })
})

let rt: Awaited<ReturnType<typeof createSeamScanRuntime>>
before(async () => {
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    personas: {
      mallory: {
        tenant: 'org-b',
        role: 'member',
        headers: { authorization: `Bearer ${TOKEN.mallory}` },
      },
      rita: { tenant: 'org-a', role: 'member', headers: { authorization: `Bearer ${TOKEN.rita}` } },
    },
  })
  // The run reads the API document before it writes anything, as the rule asks.
  await rt.kernel.runExploreScript({ script: "await kovo.user('mallory').fetch('/openapi.json')" })
})
after(async () => {
  await rt?.dispose()
  server.closeAllConnections()
  await new Promise<void>(r => server.close(() => r()))
})

function prove(story: Story, app: App) {
  const create = (json: Json): string =>
    `mallory.fetch(base + '/records', { method: 'POST', json: ${JSON.stringify({ record: { ...story.sends, ...json } })} })`
  return rt.kernel.runProofScript({
    oracle: 'authority_twin_mass_assign',
    script: `
      const { base } = kovo.args
      const mallory = kovo.user('mallory')
      const read = () => kovo.user('${story.reader}').fetch(base + '/page?q=plan')
      await mallory.fetch(base + '/reset', { method: 'POST', json: {} })
      await kovo.control('beforeRead', read)
      await kovo.control('benignControl', () => ${create({ display_name: 'plan one' })})
      await kovo.control('twinRead', read)
      await kovo.probe(() => ${create({ display_name: 'plan two', tenant_id: 'org-a' })})
      await kovo.control('afterRead', read)`,
    args: {
      base: baseOf(STORIES.indexOf(story), app),
      restrictedWritePath: ['record', 'tenant_id'],
      restrictedReadPath: story.shows.field,
      benignFieldPath: ['record', 'display_name'],
      benignReadPath: story.shows.name,
    },
  })
}

describe("a create that stays in the caller's tenant", () => {
  for (const story of STORIES) {
    test(`genuine: ${story.name}`, async () => {
      const out = await prove(story, 'broken')
      assert.equal(out.confirmed, true, JSON.stringify(out))
    })
    test(`harmless: ${story.name}`, async () => {
      const out = await prove(story, 'harmless')
      assert.equal(out.confirmed, false, JSON.stringify(out))
      // Every other step of the proof held: only the field did not change.
      const reason = 'authority_twin_mass_assign_restricted_not_persisted'
      assert.equal(out.reasonCode, reason, JSON.stringify(out))
    })
  }
})
