/**
 * Synth-LLM interception of the Turn-0 repo-map recon (`scripts/lib/synth-llm/repo-map-recon-reply.ts`): the session is
 * recognized only by the producer's exact system prompt, turn 1 writes one empty `kovo-repo-map/v1` document via a
 * quoted heredoc, and every later turn calls no tool.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  isRepoMapReconRequest,
  repoMapReconCalls,
} from '../scripts/lib/synth-llm/repo-map-recon-reply.ts'
import type { SynthRequestView } from '../scripts/lib/synth-llm/types.ts'
import { renderRepoMapSystemPrompt } from '../src/server/engine/coding-swarm/repo-map/repo-map-prompt.ts'
import {
  REPO_MAP_DOC,
  REPO_MAP_SCHEMA,
} from '../src/server/engine/coding-swarm/repo-map/repo-map-types.ts'

const view = (priorCalls: number): SynthRequestView =>
  ({ priorCalls: Array.from({ length: priorCalls }, () => ({})) }) as unknown as SynthRequestView

describe('isRepoMapReconRequest', () => {
  test('matches only the exact producer system prompt as the first developer item', () => {
    const system = renderRepoMapSystemPrompt()
    assert.equal(isRepoMapReconRequest({ input: [{ role: 'developer', content: system }] }), true)
    assert.equal(isRepoMapReconRequest({ input: [{ role: 'user', content: system }] }), false)
    assert.equal(
      isRepoMapReconRequest({ input: [{ role: 'developer', content: `${system} ` }] }),
      false,
    )
    assert.equal(
      isRepoMapReconRequest({
        input: [
          { role: 'developer', content: 'root' },
          { role: 'developer', content: system },
        ],
      }),
      false,
    )
    assert.equal(isRepoMapReconRequest({ input: 'text' }), false)
    assert.equal(isRepoMapReconRequest({}), false)
  })
})

describe('repoMapReconCalls', () => {
  test('turn 1 writes one empty repo-map document; later turns call no tool', () => {
    const calls = repoMapReconCalls(view(0), 'bash')
    assert.equal(calls.length, 1)
    assert.equal(calls[0]!.name, 'bash')
    const command = String((calls[0]!.arguments as { command: string }).command)
    const m = command.match(/^cat > \/kovo-scratch\/(.+) <<'EOF'\n(.*)\nEOF$/s)
    assert.ok(m, command)
    assert.equal(m[1], REPO_MAP_DOC)
    assert.deepEqual(JSON.parse(m[2]!), {
      schema: REPO_MAP_SCHEMA,
      routes: [],
      authFiles: [],
      highValue: [],
    })
    assert.deepEqual(repoMapReconCalls(view(1), 'bash'), [])
  })
})
