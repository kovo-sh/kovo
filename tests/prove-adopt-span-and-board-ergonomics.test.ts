/**
 * Prove / board ergonomics pins:
 *   - `secondary_fk_write` declares `fkLeafPath` in its registry contract (the `--dry-run` listing names it).
 *   - `kovo-board` treats a standalone `-` as piped stdin.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { boardLeadHost, factBoundBoard } from './helpers/swarm-board-test-factory.ts'
import { SwarmBoard, renderSwarmBoardEvent } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { runKovoBoardCommand } from '../src/server/engine/coding-swarm/kovo-board-command.ts'
import { ROUTE_ORACLE_SPECS } from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { proofRegistryContractOf } from '../src/server/verify/coding-prove/prove-script-preflight.ts'

describe('secondary_fk_write declares fkLeafPath for --dry-run', () => {
  const spec = ROUTE_ORACLE_SPECS.find(s => s.canonicalName === 'cross_tenant_write')!
  const mode = spec.modes.find(m => m.mode === 'secondary_fk_write')!

  it('registers fkLeafPath as a required param', () => {
    assert.deepEqual(
      mode.requiredParams.map(p => p.name),
      ['fkLeafPath'],
    )
  })

  it('the --dry-run registry contract lists it verbatim, whatever the script carries', () => {
    for (const script of [mode.exampleScript, '']) {
      const c = proofRegistryContractOf({ oracle: spec.canonicalName, mode: mode.mode, script })
      assert.equal(c.ready, true)
      const line = c.lines.find(l => l.startsWith(`mode ${mode.mode} (`))
      assert.ok(line?.endsWith('params [fkLeafPath]'), c.lines.join('\n'))
    }
    const none = proofRegistryContractOf({ oracle: spec.canonicalName, mode: 'nope', script: '' })
    assert.equal(none.ready, false, 'an unregistered mode is never ready (fail closed)')
  })
})

describe('kovo-board: standalone - reads piped stdin', () => {
  it('fact / lead take stdin for a sole - word; - without stdin is a usage error', () => {
    const { board: b } = factBoundBoard()
    assert.equal(
      runKovoBoardCommand(
        b,
        'w1',
        ['fact', '--basis', 'source_only', '-'],
        'piped fact\n',
        new SourceRouteSink(),
        boardLeadHost(),
      ).exitCode,
      0,
    )
    assert.equal(
      runKovoBoardCommand(
        b,
        'w1',
        ['lead', 'orders', '--route', 'GET /orders', '-'],
        'piped lead',
        new SourceRouteSink(),
        boardLeadHost(),
      ).exitCode,
      0,
    )
    assert.equal(
      runKovoBoardCommand(
        b,
        'w1',
        ['fact', '--basis', 'source_only', '-'],
        undefined,
        new SourceRouteSink(),
        boardLeadHost(),
      ).exitCode,
      2,
    )
    assert.equal(
      runKovoBoardCommand(
        b,
        'w1',
        ['fact', '--basis', 'source_only', 'a', '-'],
        'ignored',
        new SourceRouteSink(),
        boardLeadHost(),
      ).exitCode,
      0,
    )
    assert.deepEqual(b.readDeltaSince(0).events.map(renderSwarmBoardEvent), [
      '#1 fact (w1) [untested source hypothesis] piped fact',
      '#2 lead (w1) -> orders [GET /orders]: piped lead',
      '#3 fact (w1) [untested source hypothesis] a -',
    ])
  })
})
