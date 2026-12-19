/** `spawn_worker` focus args: an LLM-emitted JSON `null` on an optional field means omitted, not malformed. */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { parseSpawnFocus } from '../src/server/engine/coding-swarm/root-spawn-focus.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'

const board = () => new SwarmBoard(() => assert.fail('no truncation expected'))
const GENERAL = { lens: null, attempt: null, lead: null }

describe('parseSpawnFocus null optional args', () => {
  it('accepts JSON null lens/lead/attempt as omitted', () => {
    assert.deepEqual(
      parseSpawnFocus({ lens: null, lead: null, attempt: null }, true, 'src', board()),
      GENERAL,
    )
    assert.deepEqual(parseSpawnFocus({ lead: null, attempt: null }, false, 'src', board()), GENERAL)
    assert.deepEqual(parseSpawnFocus({}, false, 'src', board()), GENERAL)
  })

  it('still rejects genuinely invalid values', () => {
    const b = board()
    assert.equal(typeof parseSpawnFocus({ lens: 'nope' }, true, 'src', b), 'string')
    assert.equal(typeof parseSpawnFocus({ lead: 'x' }, true, 'src', b), 'string')
    assert.equal(typeof parseSpawnFocus({ lead: 1.5 }, true, 'src', b), 'string')
    assert.equal(typeof parseSpawnFocus({ lead: 1 }, true, 'src', b), 'string')
    assert.equal(
      typeof parseSpawnFocus({ attempt: { group: 'g', k: 1 } }, true, 'src', b),
      'string',
    )
    assert.equal(
      typeof parseSpawnFocus({ attempt: { group: 'g', k: 2 } }, false, 'src', b),
      'string',
    )
  })

  it('parses a valid attempt next to a null lead', () => {
    const f = parseSpawnFocus({ lead: null, attempt: { group: ' g ', k: 2 } }, true, 'src', board())
    assert.deepEqual(f, { lens: null, attempt: { group: 'g', k: 2 }, lead: null })
  })
})
