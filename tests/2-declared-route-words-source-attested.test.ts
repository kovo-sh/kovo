/**
 * A target with no spec: a worker reads `GET /api/crmwrkspcs/config` in the source and registers it at its `file:line`.
 * Another fork's page shows the menu word `crmwrkspcs`, letters nobody can speak, so it may be a token. The route spells that word out, so the page leaked no token and
 * the round is reviewed. Rung 1 (127.0.0.1 only): the real route sink, surface checkpoint and production close.
 * The clean twins still veto: a route only the wire showed, and a leaked token a worker registered as if it were a route.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import {
  parseSurfaceCheckpoint,
  surfaceCheckpointOf,
  writeSurfaceCheckpoint,
} from '../src/server/engine/coding-swarm/seam-surface-checkpoint.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import type { AttorneyInvocation } from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import {
  declaredRouteReaderOf,
  sourceSpellsRoute,
  type HeldRoute,
} from '../src/server/verify/policy-corroboration/declared-route-words.ts'
import {
  NO_RUN_AUTHORITY,
  SEALED_GRANT_BEFORE_PROBE,
} from '../src/server/verify/policy-corroboration/state-pollution.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { grantFactOf } from './helpers/earlier-grants.ts'
import { exportSnapshotOf } from './fixtures/c111-open-by-design/timestamped-export-twin.ts'
import { closeScan, type RecordedHit } from './helpers/close-scan.ts'
import { ORIGIN } from './helpers/review-lead-premise-fixture.ts'
import type { ApprovedRunPersona } from './v4-tier-helpers.ts'

const CONFIG = '/api/crmwrkspcs/config'
/** A letters-only value the running app minted: no source file spells it. */
const TOKEN = 'xkqvbmzt'
const ROUTES_FILE = 'src/routes.js'
const ROUTES_SOURCE = `app.get('${CONFIG}', readConfig)\napp.get('/join/:token', join)\n`

const fact = (
  exchangeId: string,
  who: string | null,
  method: string,
  path: string,
  status: number,
  over: Partial<KisFact> = {},
): KisFact => ({
  ...{ exchangeId, seq: null, origin: ORIGIN, method, path, status, requestHeaders: {} },
  ...{ actorPersona: who, actorTenant: who === null ? null : 'org-a', isAnonymous: who === null },
  ...over,
})
const answering = (body: unknown): Partial<KisFact> => ({
  responseBody: JSON.stringify(body),
  responseJson: body,
})

/** The surface a run ends with once a worker ran `kovo-board route` on `rows` over a real checkout. */
function registered(t: TestContext, rows: readonly string[]) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-p61-2-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  mkdirSync(join(dir, 'repo/src'), { recursive: true })
  writeFileSync(join(dir, 'repo', ROUTES_FILE), ROUTES_SOURCE)
  const ledger = new RunSurfaceLedger()
  const counters = new Map<string, number>()
  const sink = new SourceRouteSink()
  sink.bind({
    repoRoot: join(dir, 'repo'),
    plane: { hostDir: join(dir, 'shared'), mountedAt: '/kovo-shared' },
    routeLedger: new RunSurfaceAdapter({
      ...{ ledger, target: ORIGIN, personas: [], onAnomaly: () => {} },
      counter: (name, delta = 1) => void counters.set(name, (counters.get(name) ?? 0) + delta),
    }),
    spillRouteCoverage: () => {},
  })
  for (const row of rows) assert.equal(sink.registerRoutes('w1', row).kind, 'registered', row)
  return { surface: ledger.snapshot(), counters }
}

describe('the declared route reader', () => {
  const codeUnder = (routes: readonly HeldRoute[], path: string, shown: string) =>
    grantFactOf(
      exportSnapshotOf(
        [
          fact('p', 'member', 'GET', path, 200, {
            ...{ stateUniverse: { kind: 'fork', forkId: 'fork-b' } },
            ...answering({ id: 7 }),
          }),
          fact('g', 'owner', 'POST', '/api/shares', 201, {
            ...{ stateUniverse: { kind: 'fork', forkId: 'fork-a' } },
            ...{ requestBody: { doc: 7, to: 'member' } },
            ...answering({ ok: true, nav: [shown] }),
          }),
        ],
        'p',
      ),
      { ...NO_RUN_AUTHORITY, declaredRoute: declaredRouteReaderOf(routes) },
    )?.code ?? null
  const route = (pathTemplate: string, provenance: HeldRoute['provenance']): HeldRoute => ({
    ...{ origin: ORIGIN, method: 'GET', pathTemplate, provenance },
  })

  test('TP: a word a source-attested route spells out is no token', () => {
    assert.equal(codeUnder([route(CONFIG, 'source_attested')], CONFIG, 'crmwrkspcs'), null)
  })

  test('TP: a long spoken word needs no route to clear it', () => {
    assert.equal(codeUnder([], '/api/workspaces/config', 'workspaces'), null)
    assert.equal(codeUnder([], CONFIG, 'crmwrkspcs'), SEALED_GRANT_BEFORE_PROBE, 'CLEAN twin')
  })

  test('CLEAN: a wire-only route, and a token in a parameter of a source-attested one', () => {
    for (const provenance of ['captured', 'placeholder'] as const)
      assert.equal(
        codeUnder([route(CONFIG, provenance)], CONFIG, 'crmwrkspcs'),
        SEALED_GRANT_BEFORE_PROBE,
        provenance,
      )
    const join = [route('/join/:token', 'source_attested'), route(`/join/${TOKEN}`, 'captured')]
    assert.equal(codeUnder(join, `/join/${TOKEN}`, TOKEN), SEALED_GRANT_BEFORE_PROBE)
  })
})

describe('the host reads the words of a source route in the anchored file', () => {
  const file = { path: ROUTES_FILE, lines: ROUTES_SOURCE.split('\n') }

  test('spelled by the text, by a file-based route, or too short to be a token', () => {
    assert.equal(sourceSpellsRoute(CONFIG, file), true)
    assert.equal(sourceSpellsRoute('/join/:token', file), true)
    assert.equal(sourceSpellsRoute('/v/admin/:id', file), true, 'short words redeem nothing')
    const byPath = { path: 'app/api/crmwrkspcs/[id]/route.ts', lines: ['export const GET = 1'] }
    assert.equal(sourceSpellsRoute('/api/crmwrkspcs/:id', byPath), true)
  })

  test('CLEAN: a value the file does not spell', () => {
    assert.equal(sourceSpellsRoute(`/join/${TOKEN}`, file), false)
    assert.equal(sourceSpellsRoute('/api/crmwrkspcs/ZQ81', file), false)
  })

  test('the fact survives the checkpoint; a row saved without it is not spelled', t => {
    const { surface, counters } = registered(t, [
      `GET ${CONFIG} ${ROUTES_FILE}:1`,
      `GET /join/${TOKEN} ${ROUTES_FILE}:2`,
    ])
    assert.equal(counters.get('route_ledger.source_routes_spelled'), 1)
    const body = JSON.parse(JSON.stringify(surfaceCheckpointOf(surface)))
    const spelled = (): unknown => {
      const read = parseSurfaceCheckpoint(body)
      assert.ok(read.kind === 'loaded')
      const resumed = new RunSurfaceLedger()
      resumed.restore(read.surface)
      return resumed.snapshot().operations.map(o => [o.identity.operation.key, o.spelledInSource])
    }
    assert.deepEqual(spelled(), [
      [`GET ${CONFIG}`, true],
      [`GET /join/${TOKEN}`, false],
    ])
    for (const o of body.operations) delete o.spelledInSource
    assert.deepEqual(spelled(), [
      [`GET ${CONFIG}`, false],
      [`GET /join/${TOKEN}`, false],
    ])
  })
})

describe('the production close of a spec-less run', () => {
  const persona = (handle: string, privilege: 'member' | 'admin'): ApprovedRunPersona => ({
    ...{ handle, roleLabel: privilege, privilege, tenantRef: 'org-a' },
    ...{ authKind: 'bearer', secret: `synthetic-credential-of-${handle}` },
  })
  const cite = (line: number, role: string) => ({
    ...{ path: 'src/keys.js', startLine: line, endLine: line },
    role,
  })
  const CONVICTION: AttorneyInvocation = {
    kind: 'submitted',
    args: {
      violationCase: 'The handler never checks the role.',
      steelmanDefense: 'A guard may be mounted in front of it.',
      platformGlobalAuthority: 'none',
      executedBranchData: 'tenant_private_or_state_change',
      executedBranchPolicy: 'restricted_or_bypassed',
      restrictionBasis: 'same_entity_read_restricted',
      requirementBasis: 'executable_production_code',
      label: 'EXPLICIT_RESTRICTION_VIOLATED',
      citations: [cite(1, 'unguarded_path'), cite(2, 'restriction')],
    },
  }

  for (const { name, path, shown, rows, scoped } of [
    {
      name: 'TP: the menu word of a route a worker read in the source',
      ...{ path: CONFIG, shown: 'crmwrkspcs', scoped: 1 },
      rows: [`GET ${CONFIG} ${ROUTES_FILE}:1`],
    },
    {
      name: 'CLEAN: the same round when only the wire showed the route',
      ...{ path: CONFIG, shown: 'crmwrkspcs', scoped: 0 },
      rows: [],
    },
    {
      name: 'CLEAN: a leaked token on a parameter of the source route',
      ...{ path: `/join/${TOKEN}`, shown: TOKEN, scoped: 0 },
      rows: [`GET /join/:token ${ROUTES_FILE}:2`],
    },
    {
      name: 'CLEAN: a leaked token a worker registered as a route at a real line',
      ...{ path: `/join/${TOKEN}`, shown: TOKEN, scoped: 0 },
      rows: [`GET /join/${TOKEN} ${ROUTES_FILE}:2`],
    },
  ])
    test(name, async t => {
      const s = await closeScan(t, {
        personas: [persona('admin', 'admin'), persona('member_a', 'member')],
      })
      s.storage.upsertEndpoint({
        ...{ runId: s.runId, origin: ORIGIN, method: 'GET', pathTemplate: path },
        source: 'surface_probe',
      })
      writeSurfaceCheckpoint({ db: s.storage.client, runId: s.runId }, registered(t, rows).surface)
      const billing = JSON.stringify({ plan: 'Enterprise', seats: 48, contact: 'Harbour desk' })
      const steps: readonly RecordedHit[] = [
        {
          ...{ who: 'admin', method: 'PATCH', path: '/api/members/9', forkId: 'fork-a' },
          ...{ request: '{"user":"member_a"}', status: 200 },
          response: JSON.stringify({ ok: true, nav: [shown] }),
        },
        ...[
          { who: null, status: 401, response: '{}' },
          { who: 'admin', status: 200, response: billing },
          { who: 'member_a', status: 200, response: billing },
        ].map(h => ({ ...h, method: 'GET', path, forkId: 'fork-b' })),
      ]
      const ids = s.record(steps)
      s.record(
        [
          { who: 'admin', status: 200, response: '{"keys":3}' },
          { who: 'member_a', status: 403, response: '{}' },
        ].map(h => ({ ...h, method: 'GET', path: '/api/admin/keys', forkId: 'fork-b' })),
      )
      const facts = steps.map((h, i) =>
        fact(ids[i]!, h.who, h.method, h.path, h.status, {
          ...answering(JSON.parse(h.response)),
          ...(h.request === undefined ? {} : { requestBody: h.request }),
        }),
      )
      const [grant, anon, control, probe] = ids
      s.seal({
        ...exportSnapshotOf(facts, probe!),
        ...{ oracle: 'access_control', reasonCode: 'missing_role_restriction_premise' },
        claims: {
          ...{ probe: probe!, privilegedControl: control!, anonControls: [anon!], controls: [] },
          ...{ transcript: ids.slice(1), priorRunGrants: [grant!] },
        },
        verdict: { confirmed: false, reasonCode: 'r', rejectedBy: 'r', reason: 'rejected' },
      } as KernelInputSnapshotV1)
      const session = s.open()
      await s.close(session, 'complete', async () => CONVICTION)
      assert.equal(s.storage.listPolicyCorroboratedAssessmentsForRun(s.runId).length, 1)
      assert.equal(session.graph.trace.get('policy.review.pollution_fork_scoped'), scoped)
      // A value that may have crossed the forks is no proof of a grant: the reviewer is shown the write beside the probe.
      assert.equal(
        session.graph.trace.get('policy.review.suspected_grants_shown') ?? 0,
        scoped === 1 ? 0 : 1,
      )
    })
})
