/** `spawn_worker` focus args: an LLM-emitted JSON `null` on an optional field means omitted, not malformed. */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { parseSpawnFocus } from '../src/server/engine/coding-swarm/root-spawn-focus.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'

const board = () => new SwarmBoard(() => assert.fail('no truncation expected'))
const GENERAL = { mode: 'finder', attempt: null, lead: null, packet: null }

describe('parseSpawnFocus null optional args', () => {
  it('accepts JSON null mode/lead/attempt as omitted', () => {
    assert.deepEqual(
      parseSpawnFocus({ mode: null, lead: null, attempt: null }, board(), () => null),
      GENERAL,
    )
    assert.deepEqual(
      parseSpawnFocus({}, board(), () => null),
      GENERAL,
    )
  })

  it('still rejects genuinely invalid values', () => {
    const b = board()
    assert.equal(typeof parseSpawnFocus({ lead: 'x' }, b, () => null), 'string')
    assert.equal(typeof parseSpawnFocus({ lead: 1.5 }, b, () => null), 'string')
    assert.equal(typeof parseSpawnFocus({ lead: 1 }, b, () => null), 'string')
    assert.equal(typeof parseSpawnFocus({ attempt: { group: 'g', k: 1 } }, b, () => null), 'string')
    for (const mode of ['audit', '', 1])
      assert.equal(typeof parseSpawnFocus({ mode }, b, () => null), 'string')
  })

  it('parses a valid attempt next to a null lead', () => {
    const f = parseSpawnFocus({ lead: null, attempt: { group: ' g ', k: 2 } }, board(), () => null)
    assert.deepEqual(f, { mode: 'finder', attempt: { group: 'g', k: 2 }, lead: null, packet: null })
  })
})
