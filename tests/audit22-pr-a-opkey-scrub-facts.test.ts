/**
 * Rung-1 pins over a real loopback target and the real `CodingProveHost` (no internal mocks):
 *   (a) a rejected flagless proof carries its host-anchored `decisive.probe`, and the disposition keys on it directly
 *       (an unanchored positional probe or an unsound wire route keys nothing);
 *   (b) an explore exchange's `path` never carries a mint plaintext, a per-round handle or a planted host marker, so two
 *       rounds land on ONE ledger route, the one a prove round's `wireRoute` names;
 *   (c) `uncollected_reports` is a raw Root footer fact;
 *   (d) the `duplicate_of_confirmed` fact carries no coaching.
 */
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import type { ProofDecisiveProbe } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { foldHostMarkers } from '../src/server/core/url/host-marker-path.ts'
import { renderRootProgressLegend } from '../src/server/engine/coding-swarm/host-facts.ts'
import {
  dispositionKeyOf,
  proveDispositionOf,
} from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import {
  renderRootFooter,
  type RootFooterFacts,
} from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import { duplicateOfConfirmedFact } from '../src/server/engine/coding-swarm/seam-confirmed-duplicates.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { exploreWirePathOf } from '../src/server/verify/coding-prove/prove-explore-path.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { liveRoutes } from './helpers/route-coverage.ts'
import { EMPTY_TALLY } from './helpers/root-surface-host.ts'
import { moneyLeft } from './helpers/main-part-money.ts'

const TC = 'kovo_tc_0123456789abcdef0123456789abcdef'
const RB = 'kovo_rb_fedcba9876543210fedcba9876543210'

/** A real loopback target (every route `status`) behind the real prove host; `sent` is what crossed the wire. */
async function loopbackHost(t: TestContext, status: number) {
  const sent: string[] = []
  const { origin } = await listenDisposable(t, (req, res) => {
    sent.push(req.url ?? '')
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end('{"ok":true}')
  })
  const persona = (id: string, tenant: string) => ({
    id,
    tenant,
    role: 'member',
    authenticated: true,
    routingHeaders: {},
  })
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'audit22-pr-a',
    targetOrigin: origin,
    personas: attestedPersonas([persona('alice', 't-a'), persona('bob', 't-b')]),
    send: async (_persona, req) => {
      const res = await fetch(new URL(req.url, origin), { method: req.method })
      return {
        status: res.status,
        headers: Object.fromEntries(res.headers),
        body: await res.text(),
      }
    },
  })
  return { host, sent, origin }
}

const ORACLE = 'cross_tenant_read'
const keyOf = (probe: ProofDecisiveProbe | null) =>
  dispositionKeyOf(
    proveDispositionOf({ oracle: ORACLE }, { confirmed: false, decisive: { probe } }),
  )

describe('(a) direct decisive.probe on a rejected proof', () => {
  it('a tagged probe is emitted off the wire and keys the flagless disposition', async t => {
    const { host, sent } = await loopbackHost(t, 403)
    const out = await host.runProofScript({
      oracle: ORACLE,
      script: [
        `await kovo.probe(() => kovo.user('bob').fetch('/api/notes/${TC}/items/7'))`,
        `await kovo.user('alice').fetch('/api/other')`,
      ].join('\n'),
    })
    assert.equal(out.confirmed, false)
    assert.equal(sent[0], `/api/notes/${TC}/items/7`)
    assert.deepEqual(out.decisive, {
      probe: {
        probeMethod: 'GET',
        dispatch: '',
        wireRoute: '/api/notes/:id/items/7',
        probeAnchor: 'tagged',
        persona: 'bob',
        protocolOp: null,
        accessDecision: 'observed',
      },
    })
    assert.equal(
      dispositionKeyOf(proveDispositionOf({ oracle: ORACLE }, out)),
      `GET /api/notes/:id/items/:id ${ORACLE}`,
    )
    // An explicit `--op` never re-keys the operation the host attests.
    const named = { oracle: ORACLE, opId: 'PATCH /api/x' }
    assert.equal(
      dispositionKeyOf(proveDispositionOf(named, out)),
      `GET /api/notes/:id/items/:id ${ORACLE}`,
    )
  })

  it('a multiplexed probe carries the protocol op its recorded body decodes to', async t => {
    const { host } = await loopbackHost(t, 403)
    const out = await host.runProofScript({
      oracle: ORACLE,
      script: `await kovo.probe(() =>
        kovo.user('bob').fetch('/graphql', { method: 'POST', json: { operationName: 'Me', query: 'query Me { me { id } }' },
      }))`,
    })
    assert.equal(out.decisive?.probe?.protocolOp, 'gql:query:me', JSON.stringify(out))
    assert.equal(
      dispositionKeyOf(proveDispositionOf({ oracle: ORACLE }, out)),
      `POST /graphql#gql:query:me ${ORACLE}`,
    )
  })

  it('an untagged round reports its positional probe as unanchored, which keys nothing', async t => {
    const { host } = await loopbackHost(t, 403)
    const out = await host.runProofScript({
      oracle: ORACLE,
      script: `await kovo.user('bob').fetch('/api/other')`,
    })
    assert.equal(out.decisive?.probe?.probeAnchor, 'none')
    assert.equal(dispositionKeyOf(proveDispositionOf({ oracle: ORACLE }, out)), null)
  })

  it('consumes every anchor and fails closed without a sound wire route', () => {
    const probe = {
      probeMethod: 'delete',
      wireRoute: '/api/x/9',
      persona: 'bob',
      protocolOp: null,
      accessDecision: 'observed',
      dispatch: '',
    } as const
    assert.equal(keyOf({ ...probe, probeAnchor: 'adjudicated' }), `DELETE /api/x/:id ${ORACLE}`)
    assert.equal(keyOf({ ...probe, probeAnchor: 'none' }), null)
    assert.equal(keyOf({ ...probe, wireRoute: null, probeAnchor: 'tagged' }), null)
    assert.equal(keyOf(null), null)
  })
})

describe('(b) explore paths carry no canary and no handle', () => {
  it('two rounds minting a fresh canary into the path share one ledger route', async t => {
    const { host, sent, origin } = await loopbackHost(t, 200)
    const plane = mkdtempSync(join(tmpdir(), 'audit22-'))
    t.after(() => rmSync(plane, { recursive: true, force: true }))
    const ledger = new RunSurfaceAdapter({
      ledger: new RunSurfaceLedger(),
      target: origin,
      counter: () => {},
      personas: [
        { id: 'alice', authenticated: true },
        { id: 'bob', authenticated: true },
      ],
      onAnomaly: () => {},
    })
    const paths = new Set<string>()
    for (const [i, actor] of ['alice', 'bob'].entries()) {
      const out = await host.runExploreScript({
        script: [
          `const c = kovo.mint('victimCanary')`,
          `await kovo.user('${actor}').fetch('/api/rows/' + c + '/tags/${RB}?q=${TC}')`,
        ].join('\n'),
      })
      assert.equal(out.ok, true, JSON.stringify(out.error))
      for (const ex of out.exchanges) paths.add(ex.path)
      const fold = { workerId: 'w1', roundId: `r${i + 1}`, personaCount: 2, plane }
      void ledger.foldExplore({ ...fold, exchanges: out.exchanges })
    }
    assert.equal(new Set(sent).size, 2, 'each round sent its own minted plaintext')
    assert.deepEqual([...paths], ['/api/rows/:id/tags/:id?q=:id'])
    assert.deepEqual(
      liveRoutes(ledger).map(r => r.op),
      ['GET /api/rows/:id/tags/:id'],
    )
  })

  it('folds both marker families in place and leaves every other byte alone', () => {
    assert.equal(foldHostMarkers(`/a/${TC}/b/${RB}`), '/a/:id/b/:id')
    assert.equal(foldHostMarkers(`/a/run-${TC}?x=1&y=p-${RB}#f`), '/a/:id?x=1&y=p-:id#f')
    for (const plain of ['/', '/a//b/?q=kovo_tc_short', '/kovo_docs/kovo_rb_', '/x/42?y=%2F'])
      assert.equal(foldHostMarkers(plain), plain)
  })

  it('a scrub that changes the segment count still never surfaces the raw path', () => {
    const scrub = (s: string) => s.replace('secret/part', '[redacted]')
    assert.equal(exploreWirePathOf('/a/secret/part?z=1', scrub), '/a/[redacted]?z=1')
  })
})

describe('(c) uncollected_reports footer fact', () => {
  const facts = (uncollectedReports: number): RootFooterFacts => ({
    money: moneyLeft(10, 0),
    spendUsd: 0,
    secondsLeft: null,
    activeChildren: 0,
    activeAuditors: 0,
    openLeads: { authz: 0, nonAuthz: 0, untagged: 0 },
    servedLeads: [],
    maxChildren: 2,
    labCopy: { kind: 'idle' },
    idleSlots: 2,
    uncollectedReports,
    provesRun: { authz: 0, nonAuthz: 0 },
    confirmed: { authz: 0, nonAuthz: 0 },
    confirmedFootholds: null,
    policySealedFootholds: null,
    transportErrorUnresolved: 0,
    rejectSplit: {
      policySealed: 0,
      notApplicable: 0,
      noRound: 0,
      hostUnarmed: 0,
      kernelOpen: 0,
      transient: 0,
    },
    forbidden: { forbidden: 0, sends: 0 },
    personaExchanges: [],
    authenticatedSends: [],
    surfaceCollapse: '',
    boardLeads: 0,
    refusedWrites: 0,
    anchoredDirs: { anchored: 0, total: 0, unvisited: [] },
    surface: EMPTY_TALLY,
    routeCoverageFile: null,
  })

  it('renders the raw count, elides zero, and has a legend row', () => {
    assert.match(renderRootFooter(facts(3)), / max_children=2 uncollected_reports=3 proves_run=/)
    assert.doesNotMatch(renderRootFooter(facts(0)), /uncollected_reports/)
    assert.match(renderRootProgressLegend(), /; uncollected_reports: /)
  })
})

describe('(d) duplicate_of_confirmed is a bare fact', () => {
  it('states the repeat and its count, nothing else', () => {
    assert.equal(
      duplicateOfConfirmedFact('bola', '/api/x/:id', 2),
      'duplicate_of_confirmed: bola on /api/x/:id was already confirmed earlier in this run (count=2)',
    )
  })
})
