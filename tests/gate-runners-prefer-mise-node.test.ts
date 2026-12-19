// Every gate-runner shell script that invokes `node --test` must select the mise.toml-pinned node first by sourcing
// scripts/lib/prefer-mise-node.sh. A runner that inherits the distro node (e.g. /usr/bin/node of another minor) can
// hang node:test on pending promises until a 900s timeout (worker-self-check.sh did, while run-fast-tests.sh passed).
// The runner list is discovered by scanning scripts/*.sh, never hand-listed.
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'

const SCRIPTS = 'scripts'
// A trailing `|| { ...; exit 1; }` fail-closed guard is allowed on both lines.
const SELECTOR_SOURCE = /^\s*(?:\.|source)\s+\S*lib\/prefer-mise-node\.sh["']?\s*(?:\|\|.*)?$/m
const SELECTOR_CALL = /^\s*prefer_mise_node\s*(?:\|\|.*)?$/m

// Merge-ops-owned runners still missing the selector. Shrink-only: each entry must still invoke `node --test` without
// the selector, so fixing one forces its removal here.
const MERGE_OPS_PENDING: ReadonlySet<string> = new Set([])

const codeLines = (src: string): string[] => src.split('\n').filter(line => !/^\s*#/.test(line))
const invokesNodeTest = (src: string): boolean =>
  codeLines(src).some(line => /(?:^|[\s;&|(])node\s+--test\b/.test(line))
const selectsPinnedNode = (src: string): boolean =>
  SELECTOR_SOURCE.test(src) && SELECTOR_CALL.test(src)

const runners = (): Array<{ path: string; src: string }> =>
  readdirSync(SCRIPTS)
    .filter(name => name.endsWith('.sh'))
    .map(name => join(SCRIPTS, name))
    .map(path => ({ path, src: readFileSync(path, 'utf8') }))
    .filter(({ src }) => invokesNodeTest(src))

test('discovery finds the known node --test runners', () => {
  const found = runners().map(r => r.path)
  for (const known of ['scripts/run-fast-tests.sh', 'scripts/worker-self-check.sh']) {
    assert.ok(found.includes(known), `${known} invokes node --test`)
  }
})

test('every scripts/*.sh that runs node --test sources lib/prefer-mise-node.sh and calls prefer_mise_node', () => {
  const missing = runners()
    .filter(({ path, src }) => !MERGE_OPS_PENDING.has(path) && !selectsPinnedNode(src))
    .map(r => r.path)
  assert.deepEqual(
    missing,
    [],
    'source scripts/lib/prefer-mise-node.sh and call prefer_mise_node before node --test',
  )
})

test('merge-ops pending exemptions are still live (shrink-only)', () => {
  const byPath = new Map(runners().map(r => [r.path, r.src]))
  for (const path of MERGE_OPS_PENDING) {
    const src = byPath.get(path)
    assert.ok(
      src !== undefined,
      `${path} no longer runs node --test: drop it from MERGE_OPS_PENDING`,
    )
    assert.ok(
      !selectsPinnedNode(src),
      `${path} now selects the pinned node: drop it from MERGE_OPS_PENDING`,
    )
  }
})
