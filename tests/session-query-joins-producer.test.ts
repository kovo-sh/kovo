/**
 * Producer -> consumer contract for `exchanges/r<N>.call.json`: the sidecar the real writer
 * (`WorkerScratch.stageExploreScript`) stages must resolve through `readScratchJoins` / `joinToolCall`, never as
 * `call_sidecar_invalid` (a hand-written fixture shape hid that drift once).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, it } from 'node:test'
import { WorkerScratch } from '../src/server/engine/coding-swarm/run-artifacts.ts'
import { joinToolCall, readScratchJoins } from '../src/server/session-query/joins.ts'

const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

it('the real explore call sidecar links tool_call rounds and marks relayed rounds, never invalid', () => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-joins-producer-'))
  dirs.push(dir)
  const scratch = new WorkerScratch(dir, undefined)
  scratch.stageExploreScript(
    'r1',
    'a()',
    () => {},
    { kind: 'tool_call', toolCallId: 'call-7' },
    'sess',
  )
  scratch.stageExploreScript('r2', 'b()', () => {}, { kind: 'relayed' }, 'sess')
  writeFileSync(join(scratch.exploreDir, 'r1-e1.meta.json'), JSON.stringify({ exchangeId: 'ex-1' }))
  writeFileSync(join(scratch.exploreDir, 'r2-e1.meta.json'), JSON.stringify({ exchangeId: 'ex-2' }))

  const joins = readScratchJoins({ kind: 'scratch', roots: [dir] })
  assert.deepEqual(joins.rounds, [
    { kind: 'linked', scratchRoot: dir, round: 1, toolCallId: 'call-7', exchangeIds: ['ex-1'] },
    { kind: 'relayed', scratchRoot: dir, round: 2, exchangeIds: ['ex-2'] },
  ])
  const call = joinToolCall({ kind: 'absent', path: '' }, joins, 'call-7')
  assert.deepEqual(
    call.rounds.map(r => r.round),
    [1],
  )
})
