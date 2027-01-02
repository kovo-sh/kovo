/**
 * Rung-1 (<5s, $0) pin: a resource-scoped member write whose body carries two host-minted `mutationCanary` values, over the
 * production in-process seam, a real 127.0.0.1 app and the untouched kernel.
 *
 * The owner's control repeats one of the two values, so the other is the probe's marker, in either mint order. An app that
 * enforces ownership rejects, and so does a round whose control repeats neither value (two probe-only canaries).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'
import { probeMarkerBesideControlOf } from '../src/server/verify/coding-prove/support/prove-probe-marker.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'

type Json = Record<string, unknown>
interface Project extends Json {
  readonly id: string
  readonly owner: string
}

const KERNEL_EVALUATED = 'coding_prove.resource_rbac.kernel_evaluated'
const USERS = new Map([
  ['Bearer tok-alice-2b7d10', 'alice'],
  ['Bearer tok-bob-9e3c44', 'bob'],
])

let host: SeamScanSharedHost
let origin = ''
/** Owning any project opens every other one. */
let vulnerable = true
const projects = new Map<string, Project>()

function reply(
  who: string | undefined,
  method: string,
  url: string,
  raw: string,
): readonly [number, Json] {
  const [, root, id, leaf] = url.split('/').filter(Boolean)
  if (!who) return [401, { error: 'unauthenticated' }]
  if (root === 'me') return [200, { id: `usr_${who}_7c1`, handle: who }]
  if (root !== 'projects') return [404, { error: 'no_route' }]
  if (!id) {
    const made = {
      ...(JSON.parse(raw) as Json),
      id: `prj_${randomUUID().replaceAll('-', '').slice(0, 14)}`,
      owner: who,
    }
    projects.set(made.id, made)
    return [201, made]
  }
  const project = projects.get(id)
  if (!project) return [404, { error: 'not_found' }]
  const owns = project.owner === who
  if (leaf) return owns ? [200, { mode: 'org' }] : [403, { error: 'forbidden' }]
  if (method === 'DELETE' && owns) {
    projects.delete(id)
    return [200, { removed: true }]
  }
  const opened = vulnerable && [...projects.values()].some(p => p.owner === who)
  if (!owns && !opened) return [403, { error: 'forbidden' }]
  if (method !== 'PATCH') return [200, project]
  const { title, note } = JSON.parse(raw) as Json
  const edited = { ...project, title, note }
  projects.set(id, edited)
  return [200, edited]
}

const server = createServer((req, res) => {
  let raw = ''
  req.on('data', c => (raw += String(c)))
  req.on('end', () => {
    const who = USERS.get(req.headers.authorization ?? '')
    const [status, body] = reply(who, req.method ?? 'GET', req.url ?? '/', raw)
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(body))
  })
})
before(async () => {
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  host = await createSeamScanSharedHost()
})
after(async () => {
  await host.dispose()
  server.closeAllConnections()
  await new Promise<void>(r => server.close(() => r()))
})

const MARK_FIRST = ['mark', 'shared'] as const
const SHARED_FIRST = ['shared', 'mark'] as const

/** alice edits bob's project, refused until she owns one; `controlNote` is the note bob's control sends. */
const scriptOf = (mints: readonly string[], controlNote: string): string => `
${mints.map(name => `const ${name} = kovo.mint('mutationCanary')`).join('\n')}
const make = async (who, name) =>
  '/api/projects/' + (await (await kovo.user(who).fetch('/api/projects', { method: 'POST', json: { name } })).json()).id
const share = (who, url) => kovo.user(who).fetch(url + '/sharing', { method: 'PUT', json: { mode: 'org' } })
const edit = (user, title, note) => user.fetch(R2, { method: 'PATCH', json: { title, note } })
const R2 = await make('bob', 'Roadmap'), other = await make('bob', 'Archive')
await kovo.user('bob').fetch(R2)
for (const url of [R2, other]) for (const who of ['bob', 'alice']) await share(who, url)
await kovo.control('privilegedControl', () => edit(kovo.user('bob'), 'by the owner', ${controlNote}))
await kovo.user('alice').fetch('/api/me')
await edit(kovo.user('alice'), mark, shared)
const mine = await make('alice', 'Notes')
afterEach(() => kovo.user('alice').fetch(mine, { method: 'DELETE' }))
await kovo.user('alice').fetch('/api/me')
await edit(kovo.users.anon, mark, shared)
await kovo.probe(() => edit(kovo.user('alice'), mark, shared), { observe: () => kovo.user('bob').fetch(R2) })
for (const who of ['alice', 'bob']) await share(who, mine)
`

async function prove(script: string, over: { readonly vulnerable: boolean }) {
  vulnerable = over.vulnerable
  projects.clear()
  const persona = (token: string) => ({
    headers: { authorization: token },
    tenant: 'org-a',
    role: 'member',
  })
  const [alice, bob] = [...USERS.keys()].map(persona)
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    { target: origin, personas: { alice: alice!, bob: bob! } },
  )
  try {
    const out = await rt.kernel.runProofScript({ oracle: 'resource_scoped_rbac', script })
    const evaluated = rt.counters()[KERNEL_EVALUATED] ?? 0
    return { out, evaluated, why: JSON.stringify({ ...out, timeline: [] }, null, 1) }
  } finally {
    await rt.dispose()
  }
}

describe('resource_scoped_rbac: a write probe carrying two canaries', () => {
  for (const [order, mints] of [
    ['marker', MARK_FIRST],
    ['shared value', SHARED_FIRST],
  ] as const)
    test(`TP twin: the canary the control did not repeat is the marker (${order} first) -> confirms`, async () => {
      const { out, evaluated, why } = await prove(scriptOf(mints, 'shared'), { vulnerable: true })
      assert.equal(out.confirmed, true, why)
      assert.ok(evaluated > 0, why)
    })

  test('clean twin: the same round over an enforced write rejects', async () => {
    const { out, why } = await prove(scriptOf(MARK_FIRST, 'shared'), { vulnerable: false })
    assert.equal(out.confirmed, false, why)
  })

  test('two probe-only canaries name no marker, so the round rejects', async () => {
    const { out, evaluated, why } = await prove(scriptOf(MARK_FIRST, "'own note'"), {
      vulnerable: true,
    })
    assert.equal(out.confirmed, false, why)
    assert.equal(out.failedStage, 'resource_scoped_rbac.readback_unbound', why)
    assert.equal(evaluated, 0, why)
  })
})

test('probeMarkerBesideControlOf: only one probe-only canary among several resolves', () => {
  const mints = ['a', 'b', 'c'].map(handle => ({
    handle,
    kind: 'mutationCanary' as const,
    plaintext: `plain-${handle}`,
  }))
  const kindOf = (probe: readonly string[], control: readonly string[] | null) => {
    const read = probeMarkerBesideControlOf(
      mints,
      { usedHandles: probe },
      control === null ? undefined : { usedHandles: control },
    )
    return read.kind === 'carried' ? read.marker : read.kind
  }
  assert.equal(kindOf(['a', 'b'], ['a']), 'plain-b')
  assert.equal(kindOf(['a', 'b'], ['b', 'c']), 'plain-a')
  assert.equal(kindOf(['a', 'b'], ['a', 'b']), 'several')
  assert.equal(kindOf(['a', 'b', 'c'], ['a']), 'several')
  assert.equal(kindOf(['a', 'b'], null), 'several')
  assert.equal(kindOf([], ['a']), 'none')
  // A single carried canary is the marker as before; the kernel refuses a control that repeats it.
  assert.equal(kindOf(['a'], ['a']), 'plain-a')
})
