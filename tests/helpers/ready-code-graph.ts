/** A published code graph that indexed exactly `files`, as `CodeGraphFrontier` reads it. */
import type { GraphAvailability } from '../../src/server/engine/coding-swarm/code-graph-frontier.ts'

export const readyCodeGraph = (files: readonly string[]): GraphAvailability => ({
  kind: 'ready',
  index: { sources: files.map(path => ({ path, coverage: { kind: 'indexed' } })), handlers: [] },
})
