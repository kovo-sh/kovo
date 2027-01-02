/**
 * `kovo-board lead --oracle` / `attach --oracle` take exactly the oracles `kovo-run --oracle` routes (rung 1, `$0`): the real
 * board command against the real prove host's preflight. Every name is read from the registries, so a new family is covered.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { runKovoBoardCommand } from '../src/server/engine/coding-swarm/kovo-board-command.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { leadOracleRefOf } from '../src/server/engine/coding-swarm/worker-prefix-fork.ts'
import { DEFAULT_ORACLE_SPEC_REGISTRY, REGISTERED_V8_FAMILIES } from '../src/server/oracle-spec.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { ORACLE_SPEC_REGISTRY } from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import {
  confirmedOracleRefs,
  oracleNotRoutableHint,
  oracleRefSettles,
  resolveOracleRoute,
} from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { VULN_TAXONOMY } from '../src/vuln-taxonomy.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { boardLeadHost, factBoundBoard } from './helpers/swarm-board-test-factory.ts'

const ROUTE = 'GET /api/items/:id'
const VERBS = ['lead', 'attach'] as const

const host = createCodingProveHost({
  ...proveHostTestPorts(),
  runId: 'board-oracle-registry-parity',
  targetOrigin: 'http://127.0.0.1:9',
  personas: attestedPersonas([
    { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
  ]),
  send: async () => ({ status: 200, headers: {}, body: '{}' }),
})

/** One `--oracle` post on a fresh board; `attach` routes a lead first posted without a route. */
function post(verb: (typeof VERBS)[number], ...oracleFlags: string[]) {
  const { board } = factBoundBoard()
  const run = (...argv: string[]) =>
    runKovoBoardCommand(board, 'w1', argv, undefined, new SourceRouteSink(), boardLeadHost())
  if (verb === 'attach') {
    const unrouted = { origin: null, route: null, oracle: null }
    board.postLead('w1', 'src', 'outlives its grant', { kind: 'model_authored' }, unrouted)
  }
  const before = board.leads.rows().length
  const flags = ['--route', ROUTE, ...oracleFlags]
  const out =
    verb === 'lead'
      ? run('lead', 'src', ...flags, 'access outlives its grant')
      : run('attach', '1', ...flags)
  return {
    out,
    posted: board.leads
      .rows()
      .slice(before)
      .map(r => r.lead.oracle),
  }
}

const registryNames = ORACLE_SPEC_REGISTRY.flatMap(s =>
  s.kind === 'route' ? [s.canonicalName, ...s.aliases] : [s.canonicalName],
)
const familiesWithoutRoute = ORACLE_SPEC_REGISTRY.filter(s => s.kind === 'v8_family').map(
  s => s.canonicalName,
)

/** Every name a worker could plausibly write: the registry, kernel labels, taxonomy names, families, in either case. */
const candidates = [
  ...new Set(
    [
      ...registryNames,
      ...REGISTERED_V8_FAMILIES,
      ...DEFAULT_ORACLE_SPEC_REGISTRY.list().flatMap(s => s.labels),
      ...VULN_TAXONOMY.flatMap(e => [e.id, ...e.aliases]),
      'not_an_oracle',
    ].flatMap(n => [n, n.toUpperCase()]),
  ),
].filter(n => n !== '' && !n.includes(' '))

describe('kovo-board --oracle takes what kovo-run --oracle routes', () => {
  for (const verb of VERBS) {
    it(`${verb}: every registry oracle is taken and kept as written`, () => {
      assert.ok(registryNames.includes('temporal_revocation'))
      assert.equal(resolveOracleRoute('temporal_revocation'), null, 'the route-only contract holds')
      for (const oracle of new Set([...registryNames, ...REGISTERED_V8_FAMILIES])) {
        const { out, posted } = post(verb, '--oracle', oracle)
        assert.equal(out.exitCode, 0, `${oracle}: ${out.text}`)
        assert.deepEqual(posted, [oracle])
      }
    })

    it(`${verb}: the verdict on every known name, in either case, is the prove host's`, () => {
      const seen = { taken: 0, refused: 0 }
      for (const oracle of candidates) {
        const routed = host.routesOracle(oracle)
        const { out, posted } = post(verb, '--oracle', oracle)
        assert.equal(out.exitCode, routed ? 0 : 2, `${oracle}: ${out.text}`)
        assert.deepEqual(posted, routed ? [oracle] : [], oracle)
        seen[routed ? 'taken' : 'refused']++
      }
      assert.ok(seen.taken > registryNames.length && seen.refused > 0, JSON.stringify(seen))
    })

    it(`${verb}: outer whitespace is trimmed, and a refused value posts nothing`, () => {
      assert.deepEqual(post(verb, '--oracle', ' temporal_revocation ').posted, [
        'temporal_revocation',
      ])
      const refusals: ReadonlyArray<readonly [readonly string[], RegExp]> = [
        [['access_control'], /class a proof is sealed under.*name the oracle: intra_tenant_rbac\b/],
        [['csrf'], /csrf_bypass \(.*browser_csrf \(/],
        [['not_an_oracle'], /"not_an_oracle" is not a routable oracle/],
        // The universal proof names no oracle, so no confirmation could ever settle a lead on it.
        [[UNIVERSAL_PROVE_ORACLE], /is not a routable oracle/],
        [[''], /is not one oracle id/],
        [['temporal_revocation idor'], /is not one oracle id/],
        [['temporal_revocation', 'temporal_revocation'], /duplicate --oracle/],
      ]
      for (const [values, why] of refusals) {
        const { out, posted } = post(verb, ...values.flatMap(v => ['--oracle', v]))
        assert.equal(out.exitCode, 2, values.join())
        assert.match(out.text, why)
        assert.deepEqual(posted, [], values.join())
      }
    })
  }

  it('the refusal lists every registry oracle, families without a route row included', () => {
    const listed = /\[([^\]]+)\]/.exec(oracleNotRoutableHint('not_an_oracle'))?.[1]?.split(', ')
    assert.deepEqual(
      listed,
      ORACLE_SPEC_REGISTRY.map(s => s.canonicalName),
    )
  })

  it('a confirmation of a family settles a lead naming it, and no lead naming another', () => {
    assert.ok(familiesWithoutRoute.length > 1)
    for (const proved of familiesWithoutRoute)
      for (const named of familiesWithoutRoute)
        assert.equal(
          confirmedOracleRefs(proved, []).some(ref =>
            oracleRefSettles(leadOracleRefOf(named), ref),
          ),
          named === proved,
          `${proved} -> ${named}`,
        )
  })
})
