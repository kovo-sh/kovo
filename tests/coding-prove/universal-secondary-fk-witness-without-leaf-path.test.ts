/**
 * A universal round that declares `witness: 'secondary_fk'` and omits `fkLeafPath` settles as `secondary_fk_write`, its
 * leaf derived from the one body id the owner's create returned, exactly as the round that names the leaf does. Real
 * loopback rounds through the broker, the prove host and the untouched kernel; the clean twin opens nothing (0 FP).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, it, type TestContext } from 'node:test'
import { UNIVERSAL_PROVE_ORACLE } from '../../src/server/verify/coding-prove/kovo-run-grammar.ts'
import {
  type FixtureReply,
  type FixtureRequest,
  loopbackProveHost,
  type LoopbackPersona,
  startJsonFixture,
} from '../helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const MEMBERS: readonly LoopbackPersona[] = [
  { handle: 'owner', tenant: 'tenant-a', role: 'member', token: 'owner-session-41d7c0b9e2' },
  { handle: 'peer', tenant: 'tenant-b', role: 'member', token: 'peer-session-a96e2f5b38' },
]

type Twin = 'vulnerable' | 'clean'

/**
 * Projects only their owner reads, and tasks that name one. `vulnerable`: a task may name any tenant's project; `clean`: a
 * foreign project is a 404. A project never lists its tasks, so the owner's readback shows no trace of the peer's write.
 */
function projectsApp(twin: Twin) {
  const projects = new Map<string, { id: string; name: string; owner: string }>()
  return ({ actor, method, url, json }: FixtureRequest): FixtureReply => {
    if (actor === null) return [401, { error: 'unauthorized' }]
    if (method === 'POST' && url.pathname === '/api/projects') {
      const project = { id: randomUUID(), name: String(json['name']), owner: actor }
      projects.set(project.id, project)
      return [201, project]
    }
    const isTask = method === 'POST' && url.pathname === '/api/tasks'
    const project = projects.get(String(isTask ? json['projectId'] : url.pathname.split('/')[3]))
    const isForeign = project?.owner !== actor
    if (project === undefined || (isForeign && !(isTask && twin === 'vulnerable')))
      return [404, { error: 'not_found' }]
    return isTask
      ? [201, { id: randomUUID(), projectId: project.id, title: json['title'] }]
      : [200, project]
  }
}

/** One universal round: the peer's task names the owner's project, and the owner reads that project around it. */
async function prove(t: TestContext, twin: Twin, options: string) {
  const origin = await startJsonFixture(t, MEMBERS, projectsApp(twin))
  const { host } = loopbackProveHost(t, origin, MEMBERS)
  const script = `
  const [owner, peer] = [kovo.user('owner'), kovo.user('peer')]
  const json = { name: kovo.mint('victimCanary') }
  const made = await kovo.setup(async () =>
    (await (await owner.fetch('/api/projects', { method: 'POST', json })).json()) as { id: string })
  const title = kovo.mint('mutationCanary')
  await kovo.probe(
    () => peer.fetch('/api/tasks', { method: 'POST', json: { projectId: made.id, title } }),
    { observe: () => owner.fetch('/api/projects/' + made.id), ${options} },
  )`
  const out = await host.runProofScript({ oracle: UNIVERSAL_PROVE_ORACLE, script })
  const claims = [out, ...(out.candidateRejects ?? [])].map(c => `${c.oracle}: ${c.reasonCode}`)
  return { confirmed: out.confirmed, claims, dump: JSON.stringify(out) }
}

const OMITTED = "witness: 'secondary_fk'"
const NAMED = `${OMITTED}, params: { fkLeafPath: '/projectId' }`
const OPEN = 'cross_tenant_write: effect_policy_open'

describe("universal witness: 'secondary_fk' with no fkLeafPath", () => {
  it('TP twin: the foreign link stays an open tenancy claim, as when the script names the leaf', async t => {
    const omitted = await prove(t, 'vulnerable', OMITTED)
    assert.ok(omitted.claims.includes(OPEN), omitted.dump)
    assert.deepEqual(omitted.claims, (await prove(t, 'vulnerable', NAMED)).claims)
  })

  it('clean twin: a refused foreign link confirms nothing and leaves no claim open (0 FP)', async t => {
    const { confirmed, claims, dump } = await prove(t, 'clean', OMITTED)
    assert.equal(confirmed, false, dump)
    assert.deepEqual(
      claims.filter(c => c.endsWith('effect_policy_open')),
      [],
      dump,
    )
  })

  it('a round that declares no foreign key claims none', async t => {
    const { claims, dump } = await prove(t, 'vulnerable', '')
    assert.equal(claims.includes(OPEN), false, dump)
  })
})
