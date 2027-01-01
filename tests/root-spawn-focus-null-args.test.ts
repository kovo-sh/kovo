/**
 * `spawn_worker` focus args: an LLM-emitted JSON `null` on an optional field, an empty `attempt` or a single-attempt
 * `k <= 1` means omitted, not malformed.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { parseSpawnFocus } from '../src/server/engine/coding-swarm/root-spawn-focus.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'

const board = () => new SwarmBoard()
const GENERAL = {
  ...{ duty: 'prover', attempt: null, forkFrom: null },
  ...{ lead: null, packet: null },
}

describe('parseSpawnFocus null optional args', () => {
  it('accepts JSON null mode/lead/attempt as omitted', () => {
    assert.deepEqual(
      parseSpawnFocus(
        { duty: 'prover', mode: null, lead: null, attempt: null },
        board(),
        () => null,
        'mounted',
      ),
      GENERAL,
    )
    assert.deepEqual(
      parseSpawnFocus({ duty: 'prover' }, board(), () => null, 'mounted'),
      GENERAL,
    )
  })

  it('still rejects genuinely invalid values', () => {
    const b = board()
    assert.equal(
      typeof parseSpawnFocus({ duty: 'prover', lead: 'x' }, b, () => null, 'mounted'),
      'string',
    )
    assert.equal(
      typeof parseSpawnFocus({ duty: 'prover', lead: 1.5 }, b, () => null, 'mounted'),
      'string',
    )
    assert.equal(
      typeof parseSpawnFocus({ duty: 'prover', lead: 1 }, b, () => null, 'mounted'),
      'string',
    )
    for (const mode of ['audit', '', 1])
      assert.equal(
        typeof parseSpawnFocus({ duty: 'prover', mode }, b, () => null, 'mounted'),
        'string',
      )
  })

  it('treats an empty or single-attempt value as a plain spawn', () => {
    for (const attempt of [{}, { k: 1 }, { k: 0 }, { group: 'g', k: 1 }, { group: '', k: 1 }])
      assert.deepEqual(
        parseSpawnFocus({ duty: 'prover', attempt }, board(), () => null, 'mounted'),
        GENERAL,
        JSON.stringify(attempt),
      )
  })

  it('refuses an invalid attempt and names the plain-spawn recovery', () => {
    for (const attempt of [
      'bad',
      [],
      1,
      { group: '', k: 2 },
      { group: 'g', k: 1.5 },
      { group: 'g', k: '2' },
      { group: 'g' },
      { k: 2 },
      { group: 7, k: 1 },
    ])
      assert.match(
        String(parseSpawnFocus({ duty: 'prover', attempt }, board(), () => null, 'mounted')),
        /omit both for an area spawn; .*there is no mode argument$/,
        JSON.stringify(attempt),
      )
  })

  it('parses a valid attempt next to a null lead', () => {
    const f = parseSpawnFocus(
      { duty: 'prover', lead: null, attempt: { group: ' g ', k: 2 } },
      board(),
      () => null,
      'mounted',
    )
    assert.deepEqual(f, {
      duty: 'prover',
      attempt: { group: 'g', k: 2 },
      forkFrom: null,
      lead: null,
      packet: null,
    })
  })
})
