/** `spawn_worker` focus args: an LLM-emitted JSON `null` on an optional field means omitted, not malformed. */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { parseSpawnFocus } from '../src/server/engine/coding-swarm/root-spawn-focus.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'

const board = () => new SwarmBoard(() => assert.fail('no truncation expected'))
const GENERAL = { attempt: null, lead: null }

describe('parseSpawnFocus null optional args', () => {
  it('accepts JSON null lead/attempt as omitted', () => {
    assert.deepEqual(
      parseSpawnFocus({ lead: null, attempt: null }, board()),
      GENERAL,
    )
    assert.deepEqual(parseSpawnFocus({}, board()), GENERAL)
  })

  it('still rejects genuinely invalid values', () => {
    const b = board()
    assert.equal(typeof parseSpawnFocus({ lead: 'x' }, b), 'string')
    assert.equal(typeof parseSpawnFocus({ lead: 1.5 }, b), 'string')
    assert.equal(typeof parseSpawnFocus({ lead: 1 }, b), 'string')
    assert.equal(
      typeof parseSpawnFocus({ attempt: { group: 'g', k: 1 } }, b),
      'string',
    )
  })

  it('parses a valid attempt next to a null lead', () => {
    const f = parseSpawnFocus({ lead: null, attempt: { group: ' g ', k: 2 } }, board())
    assert.deepEqual(f, { attempt: { group: 'g', k: 2 }, lead: null })
  })
})
