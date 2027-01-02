/** Wait for a plane's code-graph build: the plane opens without it, so a test about the graph waits for its end itself. */
import assert from 'node:assert/strict'
import { setTimeout as sleep } from 'node:timers/promises'
import {
  codeGraphOpeningLine,
  codeGraphStatus,
} from '../../src/server/engine/coding-swarm/code-graph-plane.ts'

/** Resolves once the build under `planeDir` published its graph or recorded why it could not. */
export async function codeGraphSettled(planeDir: string): Promise<void> {
  for (let waitedMs = 0; codeGraphStatus(planeDir).kind === 'pending'; waitedMs += 10) {
    assert.ok(waitedMs < 60_000, 'the code-graph build never settled')
    await sleep(10)
  }
}

/**
 * The recorded messages as JSON with the opening's code-graph line as one word and the graph's files off its file list. An agent is opened beside the build, so
 * whether its opening says `still building` or carries the summary is a race that two equal runs may settle differently.
 */
export function withoutCodeGraphState(messages: unknown, planeDir: string): string {
  const ready = ['/kovo-shared', planeDir].map(mountedAt =>
    JSON.stringify(codeGraphOpeningLine({ hostDir: planeDir, mountedAt })).slice(1, -1),
  )
  return ready.reduce(
    (text, line) => text.replaceAll(line, 'Code graph'),
    JSON.stringify(messages)
      .replaceAll(/Code graph: still building[^\\"]*/g, 'Code graph')
      .replaceAll(/\bcode-graph[\w.-]*, /g, ''),
  )
}
