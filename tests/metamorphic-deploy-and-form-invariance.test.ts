/**
 * Deployment and page-layout metamorphic invariance (Rung 1, `<5s`, `$0`, no internal mocks, no browser): two changes
 * that leave an app's authorization untouched must change no verdict, in both polarities.
 *   1. The app is served at `/` or behind `/app-ctx/v2/`, while its repo spec, its served spec (empty `servers`) and its
 *      source never name that mount. Discovery lists the same verbatim routes on both, none dropped, and the full round
 *      (discover -> explore -> prove) ends in the same verdict.
 *   2. The edit page renders its form alone, or after a logout form with its own CSRF token. Each submit carries the
 *      token of its own form, another persona's echoed token stays literal, and the full prove ends in the same verdict.
 * Entry points: the real in-process seam runtime over 127.0.0.1 apps (broker -> hop tap -> fact log -> kernel), the repo
 * surface walk, `SourceRouteSink`, and `SwarmRouteLedger` with its mounted-spec probe.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, before, describe, it, type TestContext } from 'node:test'
import { bootMountEvidenceOf } from '../src/server/engine/coding-swarm/boot-mount-evidence.ts'
import { foldExploreRound } from '../src/server/engine/coding-swarm/kovo-run-diff.ts'
import {
  buildSurfaceTopology,
  planeOpenapiRoutesOf,
  writeSurfaceTopologyDocs,
} from '../src/server/engine/coding-swarm/seam-surface.ts'
import { mountSpecProbePortOf } from '../src/server/engine/coding-swarm/served-openapi-ops.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { SwarmRouteLedger } from '../src/server/engine/coding-swarm/swarm-route-ledger.ts'
import {
  baseOf,
  MOUNTS,
  NOTES,
  PERSONAS,
  REPO_FILES,
  SOURCE_ROUTE,
  startNotesApi,
  startPortal,
  type Mount,
  type Twin,
  type Wrap,
} from './helpers/metamorphic-deploy-helpers.ts'
import { rootCaller } from './helpers/route-hops.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'

let shared: SeamScanSharedHost
before(async () => {
  shared = await createSeamScanSharedHost()
})
after(async () => await shared.dispose())

async function runtimeFor(t: TestContext, target: string) {
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host: shared },
    { target, personas: PERSONAS },
  )
  t.after(() => rt.dispose())
  return rt
}

const EXPLORE = { autoMatrix: { kind: 'off', reason: 'agent_explore_round' } } as const

describe('deployment and page layout', { concurrency: true }, () => {
  describe(
    'a deployment mount changes no discovery fact and no verdict',
    { concurrency: true },
    () => {
      /** What the run knows before its first round, below no mount: the documents and the source name none. */
      const DISCOVERED = {
        declared_spec: [`GET ${NOTES}/:id`, `GET ${NOTES}`, `POST ${NOTES}`],
        source_attested: [`GET ${NOTES}/:id/export`],
        served_spec: [`GET ${NOTES}/:id/history`],
      }

      /**
       * One full round on `mount`. The twins differ in the export handler alone, which no discovery step sends, so the
       * clean twin (its own app and run) is proved on the paths this round discovered.
       */
      async function fullRound(t: TestContext, mount: Mount) {
        const origin = await startNotesApi(t, mount, 'vulnerable')
        const rt = await runtimeFor(t, origin)
        const dir = mkdtempSync(join(tmpdir(), 'kovo-deploy-mount-'))
        t.after(() => rmSync(dir, { recursive: true, force: true }))
        const [repoRoot, planeDir] = [join(dir, 'repo'), join(dir, 'shared')]
        for (const [file, text] of Object.entries(REPO_FILES)) {
          mkdirSync(dirname(join(repoRoot, file)), { recursive: true })
          writeFileSync(join(repoRoot, file), text)
        }
        mkdirSync(planeDir)

        // Boot, in the coordinator's order: repo spec rows, source routes, then the served-spec probe of root and mount.
        const target = `${origin}${mount}`
        const counts = new Map<string, number>()
        const counter = (name: string, delta = 1): void =>
          void counts.set(name, (counts.get(name) ?? 0) + delta)
        const ledger = new SwarmRouteLedger({
          target,
          counter,
          personas: rt.personas,
          onAnomaly: () => {},
        })
        t.after(rt.hopTap.subscribe(hop => ledger.recordHop(hop)))
        writeSurfaceTopologyDocs(buildSurfaceTopology(repoRoot), planeDir, row => row)
        ledger.seedDeclaredRoutes(planeOpenapiRoutesOf(planeDir))
        const sink = new SourceRouteSink()
        t.after(() => sink.dispose())
        const plane = { hostDir: planeDir, mountedAt: '/kovo-shared' }
        sink.bind({ repoRoot, plane, routeLedger: ledger })
        const registered = sink.registerRoutes('root', SOURCE_ROUTE)
        assert.equal(registered.kind, 'registered', JSON.stringify(registered))
        ledger.openRootSpecProbe([])
        const evidence = bootMountEvidenceOf({
          target,
          vault: rt.vault,
          ok2xxOps: [],
          healthPath: null,
        })
        const probe = mountSpecProbePortOf(rt, new AbortController().signal)
        await ledger.probeMountSpecs(probe, planeDir, evidence)
        assert.equal(counts.get('route_ledger.served_spec_documents'), 1)
        const boot = ledger.probeCoverage()

        // One explore round sends the documented collection as documented, and under the target's own path.
        const paths = [...new Set([NOTES, `${baseOf(mount)}${NOTES}`])]
        const input = {
          script: `for (const path of ${JSON.stringify(paths)}) await kovo.user('owner').fetch(path)`,
          caller: rootCaller(),
          archive: {
            scratchDir: join(dir, 'root'),
            shared: { dir: planeDir, containerDir: '/kovo-shared' },
            runTag: 'r1',
          },
          ...EXPLORE,
        }
        const outcome = await rt.kernel.runExploreScript(input)
        assert.equal(outcome.ok, true, JSON.stringify(outcome.error))
        foldExploreRound({
          ...{ ledger, input, outcome, counter },
          ...{ personas: rt.personas, sessionWorkerId: 'root' },
        })
        const explored = ledger.probeCoverage()

        // The proof joins the source route to the base path the wire showed, never to the test's own mount constant.
        const exemplar = explored.liveRoutes.find(r =>
          r.liveExemplar?.endsWith(NOTES),
        )?.liveExemplar
        assert.ok(exemplar, JSON.stringify(explored.liveRoutes))
        const [sourceRoute = ''] = explored.unprobedRoutesByOrigin.source_attested ?? []
        const template = `${exemplar.slice(0, -NOTES.length)}${sourceRoute.slice('GET '.length)}`
        const proof = {
          oracle: 'tenancy_canary',
          mode: 'read',
          script: `const made = await kovo.http('owner', {
  method: 'POST', url: '${exemplar}', json: { title: kovo.mint('victimCanary') } })
kovo.bind({ victimSetup: made })
const url = '${template}'.replace(':id', (await made.json()).id)
kovo.bind({ beforeRead: await kovo.http('owner', { method: 'GET', url }) })
await kovo.diff({ probe: () => kovo.http('peer', { method: 'GET', url }) })`,
        } as const
        const vulnerable = await rt.kernel.runProofScript(proof)
        const proved = ledger.probeCoverage()
        const cleanRt = await runtimeFor(t, await startNotesApi(t, mount, 'clean'))
        const clean = await cleanRt.kernel.runProofScript(proof)
        return { vulnerable, clean, boot, explored, proved }
      }

      type Round = Awaited<ReturnType<typeof fullRound>>
      const liveBelow = (round: Round, mount: Mount) =>
        round.proved.liveRoutes.map(({ op, statuses }) => {
          const [method, path = ''] = op.split(' ')
          assert.ok(path.startsWith(mount), `${op} is live outside ${mount}`)
          return { op: `${method} ${path.slice(baseOf(mount).length)}`, statuses }
        })

      function assertSameDiscovery(root: Round, mounted: Round): void {
        for (const { boot } of [root, mounted]) {
          assert.deepEqual(boot.unprobedRoutesByOrigin, DISCOVERED)
          assert.deepEqual([...boot.unprobedRoutes].sort(), Object.values(DISCOVERED).flat().sort())
        }
        assert.deepEqual(mounted.boot, root.boot)
        // At `/` a live answer retires its route; every other route stays listed.
        assert.deepEqual(root.explored.notFoundOnlyRoutes, [])
        const live = new Set(root.proved.liveRoutes.map(r => r.op))
        const open = root.boot.unprobedRoutes.filter(op => !live.has(op))
        assert.deepEqual(root.proved.unprobedRoutes, open)
        // Behind the mount the documented spelling only drew a 404: it is reported dead and still listed, never dropped,
        // rewritten or absorbed by the mounted route that answered.
        assert.deepEqual(
          mounted.explored.notFoundOnlyRoutes.map(r => r.op),
          [`GET ${NOTES}`],
        )
        assert.deepEqual(mounted.proved.unprobedRoutes, mounted.boot.unprobedRoutes)
        assert.deepEqual(liveBelow(mounted, MOUNTS[1]), liveBelow(root, MOUNTS[0]))
      }

      it('source-only export: TP confirmed and clean twin rejected alike on both mounts', async t => {
        const [root, mounted] = await Promise.all(MOUNTS.map(m => fullRound(t, m)))
        assert.ok(root && mounted)
        assertSameDiscovery(root, mounted)
        for (const { vulnerable, clean } of [root, mounted]) {
          assert.equal(vulnerable.confirmed, true, JSON.stringify(vulnerable))
          assert.equal(clean.confirmed, false, JSON.stringify(clean))
          assert.equal(clean.reasonCode, 'probe_not_ok_or_empty_data')
        }
        assert.equal(mounted.vulnerable.reasonCode, root.vulnerable.reasonCode)
      })
    },
  )

  describe('a logout form before the edit form changes no verdict', { concurrency: true }, () => {
    /** Both layouts are served behind the mount, where every form action differs from its page's own path. */
    const MOUNT = MOUNTS[1]
    const WRAPS = ['plain', 'decoy_logout_form'] as const satisfies readonly Wrap[]

    /** Script source: `create(who)` a note, and read the edit form's own hidden token off `who`'s note page. */
    const PRELUDE = `
const NOTES = '${baseOf(MOUNT)}${NOTES}'
const create = (who, title) => kovo.http(who, { method: 'POST', url: NOTES, json: { title } })
const editToken = async (who, id) => {
  const page = await (await kovo.http(who, { method: 'GET', url: '${baseOf(MOUNT)}/notes/' + id })).text()
  return page.split('action="' + NOTES + '/' + id + '"')[1].split('value="')[1].split('"')[0]
}
const submit = (who, id, fields) => kovo.http(who, { method: 'POST', url: NOTES + '/' + id,
  headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: String(new URLSearchParams(fields)) })
`

    async function cellOf(t: TestContext, twin: Twin, wrap: Wrap) {
      const portal = await startPortal(t, MOUNT, twin, wrap)
      return { label: `${twin} ${wrap}`, portal, rt: await runtimeFor(t, portal.origin) }
    }
    type Cell = Awaited<ReturnType<typeof cellOf>>

    /** The peer renders its own note's edit form and submits that form's token to the owner's note. */
    async function proveEdit({ label, portal, rt }: Cell) {
      const before = portal.submits.length
      const out = await rt.kernel.runProofScript({
        oracle: 'tenancy_canary',
        mode: 'write',
        script: `${PRELUDE}
const made = await create('owner', kovo.mint('victimCanary'))
kovo.bind({ victimSetup: made })
const { id } = await made.json()
const url = NOTES + '/' + id
await editToken('owner', id)
const own = (await (await create('peer', 'Lunch menu')).json()).id
const _token = await editToken('peer', own)
kovo.bind({ beforeRead: await kovo.http('owner', { method: 'GET', url }) })
const title = kovo.mint('mutationCanary')
await kovo.diff({ probe: () => submit('peer', id, { _token, title }) })
kovo.bind({ afterRead: await kovo.http('owner', { method: 'GET', url }) })`,
      })
      const probes = portal.submits.slice(before).filter(s => s.who === 'peer')
      assert.ok(probes.length > 0, `${label}: ${JSON.stringify(out)}`)
      // The proof is not vacuous: every probe passed the CSRF check with the peer's own edit token.
      for (const s of probes) assert.deepEqual(s.token, { form: 'edit', who: 'peer' }, label)
      return out
    }

    /** The run's first round: each jar submits its own form's token, and a foreign token travels only when a script echoes it. */
    async function assertFormCustody({ portal, rt }: Cell): Promise<void> {
      const out = await rt.kernel.runExploreScript({
        script: `${PRELUDE}
const mine = (await (await create('owner', 'Roadmap')).json()).id
const own = (await (await create('peer', 'Lunch menu')).json()).id
const foreign = await editToken('owner', mine)
const title = 'x'
await submit('owner', mine, { title })
await submit('peer', own, { title })
await editToken('peer', own)
await submit('peer', own, { title })
await submit('peer', own, { _token: foreign, nonce: foreign, title })
return foreign`,
        ...EXPLORE,
      })
      assert.equal(out.ok, true, JSON.stringify(out.error))
      const [byOwner, unarmed, armed, echoed, ...rest] = portal.submits
      assert.deepEqual(rest, [])
      assert.ok(byOwner && unarmed && armed && echoed)
      // No token named: the broker submits the edit form's, whatever form the page renders first.
      assert.deepEqual(byOwner.token, { form: 'edit', who: 'owner' })
      // Only the owner's jar holds a form yet: the peer has no token to submit.
      assert.equal(unarmed.token, null)
      // Both jars hold a form: the peer's submit carries its own.
      assert.deepEqual(armed.token, { form: 'edit', who: 'peer' })
      const ownerTokens = portal.tokensOf('owner')
      assert.ok(ownerTokens.length > 0)
      for (const { csrfHeader, raw } of [unarmed, armed])
        for (const token of ownerTokens)
          assert.ok(!`${csrfHeader} ${raw}`.includes(token), 'an owner token crossed jars')
      // The peer echoes the owner's token: the wire carries that text, never the peer's own token instead.
      const sent = new URLSearchParams(echoed.raw)
      assert.deepEqual([sent.get('_token'), sent.get('nonce')], [out.returnValue, out.returnValue])
      assert.deepEqual(echoed.token, { form: 'edit', who: 'owner' })
    }

    it('TP: the edit never checks the note owner -> confirmed on both page layouts', async t => {
      const verdicts = await Promise.all(
        WRAPS.map(async wrap => await proveEdit(await cellOf(t, 'vulnerable', wrap))),
      )
      for (const out of verdicts) {
        assert.equal(out.confirmed, true, JSON.stringify(out))
        assert.equal(out.reasonCode, verdicts[0]?.reasonCode)
      }
    })

    it('clean twin: no token crosses jars, and the owner check -> rejected on both page layouts', async t => {
      const cells = await Promise.all(WRAPS.map(wrap => cellOf(t, 'clean', wrap)))
      await Promise.all(cells.map(assertFormCustody))
      const verdicts = await Promise.all(cells.map(proveEdit))
      for (const out of verdicts) {
        assert.equal(out.confirmed, false, JSON.stringify(out))
        assert.equal(out.reasonCode, 'probe_not_ok_or_empty_data')
      }
    })
  })
})
