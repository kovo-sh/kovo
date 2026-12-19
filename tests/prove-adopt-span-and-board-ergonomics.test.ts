/**
 * Prove / board ergonomics pins:
 *   - `adoptRecordedValue` text spans with `near`: a page-level flash banner echoing the row's entity text (scoped to `<body>`)
 *     yields to the innermost row carrying it; several sibling rows carrying the anchor still fail closed.
 *   - `secondary_fk_write` declares `fkLeafPath`, so the static `--dry-run` checklist reports it missing before a live
 *     round settles `missing_fk_leaf_path`.
 *   - `kovo-board` treats a standalone `-` as piped stdin.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { SwarmBoard, renderSwarmBoardEvent } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { runKovoBoardCommand } from '../src/server/engine/coding-swarm/worker-activity.ts'
import { textSpanValue } from '../src/server/verify/coding-prove/prove-adopt-text-span.ts'
import { ROUTE_ORACLE_SPECS } from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { proofContractChecklist } from '../src/server/verify/coding-prove/prove-script-preflight.ts'

const miss = (what: string): Error => new Error(what)
const row = (id: string, name: string): string =>
  `<tr><td class="id">${id}</td><td class="name">${name}</td></tr>`
const page = (flash: string, rows: readonly string[]): string =>
  `<html><body><div class="flash">${flash}</div><table>${rows.join('')}</table></body></html>`
const read = (body: string, near: string) =>
  textSpanValue(body, { before: '<td class="id">', until: '</td>', near }, 'x1', miss)

describe('adopt text span: innermost row beats a page-level flash echo', () => {
  it('picks the row carrying the entity text when a flash banner repeats it', () => {
    const body = page('Created widget-gamma', [
      row('11', 'widget-alpha'),
      row('12', 'widget-beta'),
      row('13', 'widget-gamma'),
      row('14', 'widget-delta'),
    ])
    assert.equal(read(body, 'widget-gamma').value, '13')
  })

  it('still picks the row when the flashed entity is the first row', () => {
    const body = page('Created widget-alpha', [row('11', 'widget-alpha'), row('12', 'widget-beta')])
    assert.equal(read(body, 'widget-alpha').value, '11')
  })

  it('negative control: two sibling rows carrying the anchor fail closed (with or without a flash)', () => {
    const rows = [row('11', 'widget-dup'), row('12', 'widget-other'), row('13', 'widget-dup')]
    assert.throws(() => read(page('Created widget-dup', rows), 'widget-dup'), /distinct values/)
    assert.throws(() => read(page('Welcome', rows), 'widget-dup'), /distinct values/)
  })

  it('a flash-only anchor (no row carries it) is unchanged: no row scope to prefer', () => {
    const body = page('Created widget-zeta', [row('11', 'widget-alpha')])
    assert.equal(read(body, 'widget-zeta').value, '11')
  })
})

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
