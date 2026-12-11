/**
 * Static guard: the dead orchestration state-machine SPI, the keyed orchestration `RunScope`, and the
 * frontier preview/commit protocol stay deleted. The live per-run scope is `core/ports/run-graph.ts`
 * `createRunScopePort` (plus the native `core/fx` scope in `run-disposers.ts`); the frontier port only
 * carries Primitive 2 root-violation edge closure for `ExecBoardManager`.
 */
import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { test } from 'node:test'

import { DefaultFrontierPort } from '../src/server/orchestration/frontier/frontier-port.ts'
import { RunActor } from '../src/server/run-actor.ts'
import { RunContext } from '../src/server/run-context.ts'

const REPO_ROOT = resolve(import.meta.dirname, '..')

test('dead orchestration SPI / state types / keyed RunScope modules stay deleted', () => {
  for (const rel of [
    'src/server/orchestration/index.ts',
    'src/server/orchestration/spi.ts',
    'src/server/orchestration/state/types.ts',
    'src/server/orchestration/scope/run-scope.ts',
  ]) {
    assert.equal(existsSync(join(REPO_ROOT, rel)), false, `${rel} must not be resurrected`)
  }
})

test('RunActor carries no orchestration scope or RunState bridge', async () => {
  const actor = new RunActor({ context: new RunContext({ runId: 'dead-state-machine-guard' }) })
  try {
    assert.equal('scope' in actor, false)
    assert.equal('initialRunState' in actor, false)
    assert.equal('createScopeRegistry' in RunActor, false)
  } finally {
    await actor.drainAndDispose()
  }
})

test('DefaultFrontierPort exposes only root-violation edge closure (no preview/commit/in-flight protocol)', () => {
  const proto = DefaultFrontierPort.prototype as unknown as Record<string, unknown>
  for (const dead of [
    'preview',
    'commit',
    'markInFlight',
    'clearInFlight',
    'isCommitted',
    'getRevision',
  ]) {
    assert.equal(dead in proto, false, `${dead} must stay deleted`)
  }
  assert.equal(typeof proto.closeRootViolationEdge, 'function')
  assert.equal(typeof proto.isRootViolationEdgeClosed, 'function')
})
