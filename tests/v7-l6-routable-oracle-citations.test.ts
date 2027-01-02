/**
 * Every oracle name a worker is told to use, or may put on a lead, is one `kovo-run --oracle` can prove (rung 1, `$0`).
 * A class label a proof is only sealed under (`access_control`) is neither cited nor accepted: the refusal names its route.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { renderRootBrief } from '../src/server/engine/coding-swarm/coordinator-prompts.ts'
import { runKovoBoardCommand } from '../src/server/engine/coding-swarm/kovo-board-command.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import {
  buildWorkerSystemPrompt,
  type WorkerPromptRuntime,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { workerDutyLine } from '../src/server/engine/coding-swarm/worker-mode.ts'
import { READ_ONLY_SEEDED_PIVOT } from '../src/server/verify/coding-prove/prove-missing-owner-diagnostic.ts'
import {
  describeOracles,
  NON_AUTHZ_PIVOT,
  NON_AUTHZ_PROVING_PATHS,
  resolveOracleRoute,
  routesOfLabel,
} from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { boardLeadHost, factBoundBoard } from './helpers/swarm-board-test-factory.ts'

const ORIGIN = 'https://app-a.test'
const ROUTE = 'GET /api/items/:id'

const runtime: WorkerPromptRuntime = {
  allowedOrigins: [ORIGIN],
  personas: [],
  kernel: { listOracles: () => [] },
  telemetry: { recordCounter: () => {} },
}
const headOf = (kind: 'root' | 'root_solo' | 'child_prover'): string =>
  buildWorkerSystemPrompt(runtime, `${ORIGIN}/`, kind).split('\nRun facts:\n')[0] ?? ''

const rootBriefOf = (maxChildren: number): string =>
  renderRootBrief({
    target: ORIGIN,
    maxChildren,
    wireIndex: { path: '/kovo-shared/wire-index.jsonl' },
  })

const COPY: Readonly<Record<string, string>> = {
  root_head: headOf('root'),
  solo_root_head: headOf('root_solo'),
  prover_head: headOf('child_prover'),
  root_brief: rootBriefOf(2),
  solo_root_brief: rootBriefOf(0),
  prover_duty: workerDutyLine('prover'),
  read_only_pivot: READ_ONLY_SEEDED_PIVOT,
  non_authz_pivot: NON_AUTHZ_PIVOT,
}

/** The names `text` offers as oracles: `--oracle <name>`, and the two sides of the "picks the oracle" line. */
const citedIn = (text: string): string[] => [
  ...[...text.matchAll(/--oracle (?!(?:ids|name)\b)(\w+)/g)].map(m => m[1]!),
  ...[...text.matchAll(/picks the oracle: (\w+) \/ (\w+)/g)].flatMap(m => [m[1]!, m[2]!]),
]

/** `snake_case` words that are only the class a route's proofs are sealed under; a quoted one is a script API literal. */
const sealedOnlyLabelsIn = (text: string): string[] =>
  (text.match(/(?<!')\b[a-z0-9]+(?:_[a-z0-9]+)+\b/g) ?? []).filter(
    w => resolveOracleRoute(w) === null && routesOfLabel(w).length > 0,
  )

function post(verb: 'lead' | 'attach', oracle: string) {
  const { board } = factBoundBoard()
  const run = (...argv: string[]) =>
    runKovoBoardCommand(board, 'w1', argv, undefined, new SourceRouteSink(), boardLeadHost())
  const flags = ['--route', ROUTE, '--oracle', oracle]
  const out =
    verb === 'lead' ? run('lead', 'src', ...flags, 'no owner check') : run('attach', '1', ...flags)
  return { out, leads: board.leads.rows().map(r => r.lead) }
}

describe('oracle names in prompt copy', () => {
  test('every cited name routes, and no sealed class label stands in for one', () => {
    for (const [name, text] of Object.entries(COPY)) {
      assert.ok(text.length > 0, name)
      for (const oracle of citedIn(text))
        assert.ok(resolveOracleRoute(oracle) !== null, `${name} cites ${oracle}`)
      assert.deepEqual(sealedOnlyLabelsIn(text), [], name)
    }
    // The reads above found the citations they are about.
    for (const head of ['root_head', 'prover_head'])
      assert.deepEqual(citedIn(COPY[head]!), ['tenancy_canary', 'intra_tenant_rbac'], head)
    assert.deepEqual(citedIn(READ_ONLY_SEEDED_PIVOT), ['intra_tenant_rbac'])
    assert.deepEqual(sealedOnlyLabelsIn('prove via access_control'), ['access_control'])
  })
})

describe('kovo-board lead --oracle', () => {
  test('takes every route, alias and family the host lists, kept as written', () => {
    const families = NON_AUTHZ_PROVING_PATHS.split(', ').map(e => /\((\w+)\)$/.exec(e)?.[1] ?? e)
    const names = describeOracles().flatMap(r => [r.canonical, ...r.aliases])
    assert.ok(names.length > 0)
    for (const oracle of new Set([...names, ...families])) {
      const { out, leads } = post('lead', oracle)
      assert.equal(out.exitCode, 0, `${oracle}: ${out.text}`)
      assert.deepEqual(
        leads.map(l => l.oracle),
        [oracle],
      )
    }
  })

  test('refuses a sealed class label, naming the route to use, and posts nothing', () => {
    assert.equal(resolveOracleRoute('access_control'), null)
    const { out, leads } = post('lead', 'access_control')
    assert.equal(out.exitCode, 2)
    assert.match(
      out.text,
      /^kovo-board lead: --oracle "access_control" is the class a proof is sealed under/,
    )
    assert.match(out.text, /name the oracle: intra_tenant_rbac$/)
    assert.deepEqual(leads, [])
  })

  test('refuses an unknown name with the routable list, on attach too', () => {
    for (const verb of ['lead', 'attach'] as const) {
      const { out, leads } = post(verb, 'not_an_oracle')
      assert.equal(out.exitCode, 2)
      assert.match(out.text, /--oracle "not_an_oracle" is not a routable oracle/)
      assert.match(out.text, /\bcross_tenant_read\b.*\bintra_tenant_rbac\b/)
      assert.deepEqual(leads, [])
    }
  })

  test('refuses a class several routes settle, naming each of them', () => {
    const { out, leads } = post('lead', 'csrf')
    assert.equal(out.exitCode, 2)
    assert.match(out.text, /csrf_bypass \(.*browser_csrf \(/)
    assert.deepEqual(leads, [])
  })
})
