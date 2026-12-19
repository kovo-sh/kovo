/**
 * Prove / board ergonomics pins:
 *   - `secondary_fk_write` declares `fkLeafPath`, so the static `--dry-run` checklist reports it missing before a live
 *     round settles `missing_fk_leaf_path`.
 *   - `kovo-board` treats a standalone `-` as piped stdin.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { SwarmBoard, renderSwarmBoardEvent } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { runKovoBoardCommand } from '../src/server/engine/coding-swarm/worker-activity.ts'
import { ROUTE_ORACLE_SPECS } from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { proofContractChecklist } from '../src/server/verify/coding-prove/prove-script-preflight.ts'

describe('secondary_fk_write declares fkLeafPath for --dry-run', () => {
  const spec = ROUTE_ORACLE_SPECS.find(s => s.canonicalName === 'cross_tenant_write')!
  const mode = spec.modes.find(m => m.mode === 'secondary_fk_write')!
  const lineOf = (script: string): string =>
    proofContractChecklist(
      { oracle: spec.canonicalName, mode: mode.mode, script },
      () => {},
    ).lines.find(l => l.startsWith(`mode ${mode.mode} (`))!

  it('registers fkLeafPath as a required param', () => {
    assert.deepEqual(
      mode.requiredParams.map(p => p.name),
      ['fkLeafPath'],
    )
  })

  it('the example (kovo.bind({ fkLeafPath })) satisfies it; dropping the bind reports it missing', () => {
    assert.match(lineOf(mode.exampleScript), /params ok \[fkLeafPath\]/)
    const unbound = mode.exampleScript
      .split('\n')
      .filter(l => !l.includes('fkLeafPath'))
      .join('\n')
    assert.match(lineOf(unbound), /params missing \[fkLeafPath\]/)
  })
})

describe('kovo-board: standalone - reads piped stdin', () => {
  it('note / fact / lead take stdin for a sole - word; - without stdin is a usage error', () => {
    const b = new SwarmBoard(() => undefined)
    assert.equal(runKovoBoardCommand(b, 'w1', ['note', '-'], 'piped note\n').exitCode, 0)
    assert.equal(runKovoBoardCommand(b, 'w1', ['lead', 'orders', '-'], 'piped lead').exitCode, 0)
    assert.equal(runKovoBoardCommand(b, 'w1', ['note', '-'], undefined).exitCode, 2)
    assert.equal(runKovoBoardCommand(b, 'w1', ['note', 'a', '-'], 'ignored').exitCode, 0)
    assert.deepEqual(b.readDeltaSince(0).events.map(renderSwarmBoardEvent), [
      '#1 note (w1) piped note',
      '#2 lead (w1) -> orders: piped lead',
      '#3 note (w1) a -',
    ])
  })
})
