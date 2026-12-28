/**
 * Worker ergonomics pins:
 *   - `kovo-board note` (the verb the board renders as `#N note`) posts instead of exiting 2; every worker-postable
 *     rendered line (`#N note`, `#N fact`, `#N lead`) names a verb the CLI accepts, and the usage error lists exactly
 *     those verbs.
 *   - Cross-tenant oracle recipes bind `a` / `b` to personas in DISTINCT tenants (never the first two personas,
 *     which may share one tenant); the intra-tenant RBAC recipe binds a same-tenant pair by declared role rank.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { renderSwarmBoardEvent, SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { runKovoBoardCommand } from '../src/server/engine/coding-swarm/kovo-board-command.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { boardLeadHost, factBoundBoard } from './helpers/swarm-board-test-factory.ts'
import { ROUTE_ORACLE_SPECS } from '../src/server/verify/coding-prove/oracle-spec-registry.ts'

describe('kovo-board verbs match the rendered board 1:1', () => {
  it('note <area> <text> and note <text> post untargeted notes (exit 0)', () => {
    const b = new SwarmBoard(() => undefined)
    const withArea = runKovoBoardCommand(
      b,
      'w13',
      ['note', 'billing', 'dry_run_ready on refunds'],
      undefined,
      new SourceRouteSink(),
      boardLeadHost(),
    )
    assert.equal(withArea.exitCode, 0, withArea.text)
    assert.match(withArea.text, /^posted note #1 /)
    assert.equal(
      runKovoBoardCommand(
        b,
        'w13',
        ['note'],
        'from stdin\n',
        new SourceRouteSink(),
        boardLeadHost(),
      ).exitCode,
      0,
    )
    assert.equal(
      runKovoBoardCommand(b, 'w13', ['note'], undefined, new SourceRouteSink(), boardLeadHost())
        .exitCode,
      2,
      'empty note is a usage error',
    )
    assert.deepEqual(b.readDeltaSince(0).events.map(renderSwarmBoardEvent), [
      '#1 note (w13) billing dry_run_ready on refunds',
      '#2 note (w13) from stdin',
    ])
  })

  it('every rendered worker post names an accepted verb; usage lists the same verbs', () => {
    const { board: b } = factBoundBoard()
    for (const argv of [
      ['fact', 'x'],
      ['note', 'y'],
      ['lead', 'orders', '--route', 'GET /orders', 'z'],
    ])
      assert.equal(
        runKovoBoardCommand(b, 'w1', argv, undefined, new SourceRouteSink(), boardLeadHost())
          .exitCode,
        0,
        argv.join(' '),
      )
    const verbs = b.readDeltaSince(0).events.map(e => renderSwarmBoardEvent(e).split(' ')[1]!)
    assert.deepEqual(verbs, ['fact', 'note', 'lead'])
    const usage = runKovoBoardCommand(
      b,
      'w1',
      ['list'],
      undefined,
      new SourceRouteSink(),
      boardLeadHost(),
    )
    assert.equal(usage.exitCode, 2)
    const usageVerbs = [...usage.text.matchAll(/kovo-board (\w+)/g)].map(m => m[1])
    assert.deepEqual(usageVerbs.sort(), [
      'acquit',
      'attach',
      'claim',
      'fact',
      'lead',
      'leads',
      'note',
      'open',
      'route',
    ])
    for (const v of verbs) assert.ok(usageVerbs.includes(v), `rendered verb ${v} is accepted`)
  })
})

interface TestPersona {
  readonly id: string
  readonly tenant: string | null
  readonly role: string | null
  readonly authenticated: boolean
  readonly rank: number | null
}
// Tenant A holds two personas, so the first two personas share one tenant.
const PERSONAS: readonly TestPersona[] = [
  { id: 'anonymous', tenant: null, role: null, authenticated: false, rank: null },
  { id: 'alice', tenant: 'org-a', role: 'admin', authenticated: true, rank: 3 },
  { id: 'amy', tenant: 'org-a', role: 'member', authenticated: true, rank: 1 },
  { id: 'bob', tenant: 'org-b', role: 'member', authenticated: true, rank: 1 },
]

/** A recipe's persona preamble: every line through its `if (!a || !b) throw` guard. */
function preambleOf(exampleScript: string): string {
  const lines = exampleScript.split('\n')
  const end = lines.findIndex(l => l.startsWith('if (!a || !b) throw'))
  assert.ok(end > 0, 'recipe has a guarded persona preamble')
  return lines.slice(0, end + 1).join('\n')
}

/** Runs a recipe's persona preamble against `PERSONAS`. */
function bindPair(
  exampleScript: string,
  personas: readonly TestPersona[] = PERSONAS,
): [TestPersona, TestPersona] {
  const preamble = preambleOf(exampleScript)
  const run = new Function('kovo', `${preamble}\nreturn [a, b]`) as (
    k: unknown,
  ) => [TestPersona, TestPersona]
  return run({ personas })
}

const routeModes = (name: string) => {
  const spec = ROUTE_ORACLE_SPECS.find(s => s.canonicalName === name)
  assert.ok(spec, name)
  return spec.modes
}

describe('oracle recipes bind tenant-correct persona pairs', () => {
  it('cross-tenant recipes pick personas in distinct tenants', () => {
    for (const name of ['cross_tenant_read', 'cross_tenant_write'])
      for (const m of routeModes(name)) {
        assert.ok(!m.exampleScript.includes('const [a, b] = kovo.personas'), m.dialectId)
        const [a, b] = bindPair(m.exampleScript)
        assert.deepEqual([a.id, b.id], ['alice', 'bob'], m.dialectId)
        assert.notEqual(a.tenant, b.tenant, m.dialectId)
      }
  })

  it('a cross-tenant recipe fails loudly when no distinct-tenant pair exists', () => {
    const [m] = routeModes('cross_tenant_read')
    const run = new Function('kovo', preambleOf(m!.exampleScript))
    assert.throws(() => run({ personas: PERSONAS.slice(0, 3) }), /distinct tenants/)
  })

  it('the intra-tenant RBAC recipe picks a same-tenant pair by declared rank, never array order', () => {
    const lowerFirst = [PERSONAS[0]!, PERSONAS[2]!, PERSONAS[1]!, PERSONAS[3]!]
    for (const m of routeModes('intra_tenant_rbac')) {
      for (const personas of [PERSONAS, lowerFirst]) {
        const [a, b] = bindPair(m.exampleScript, personas)
        assert.deepEqual([a.id, b.id], ['alice', 'amy'], m.dialectId)
        assert.equal(a.tenant, b.tenant)
        assert.ok((a.rank ?? -1) > (b.rank ?? -1))
      }
    }
  })
})
