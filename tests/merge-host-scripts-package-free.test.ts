/**
 * The merge host's checkout has no `node_modules`: a script that runs there must start without any npm package. Every one
 * of its entry points is listed here, and no package may be reachable from it by static imports (Node's own parser lists
 * them, helpers/static-package-reach.mts). Lazy loads are not seen here: merge-host-ops-without-packages.test.ts runs the
 * operations that need a package.
 *
 * On a failure the message names the import chain. Cut it where the entry point needs only a type, a constant or a pure
 * helper (split that file); an operation that really needs the package goes through scripts/lib/pool-op.mts.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import test from 'node:test'
import type { Reach } from './helpers/static-package-reach.mts'

const REPO = resolve(import.meta.dirname, '..')

/** Every script the merge host starts. `open`: still reaches a package, and another change owns the cut. */
const ENTRY_POINTS: Readonly<Record<string, 'clean' | 'open'>> = {
  // The merge train.
  'scripts/merge-queue-daemon.mjs': 'clean',
  'scripts/merge-batch.mjs': 'clean',
  'scripts/lib/merge-train-queue.mjs': 'clean',
  'scripts/lib/merge-train-land.mts': 'clean',
  'scripts/lib/merge-train-kernel-review.mts': 'clean',
  'scripts/lib/merge-train-manifest-conflict.mts': 'clean',
  'scripts/lib/merge-train-compose-child.mts': 'clean',
  'scripts/lib/merge-docker-suite.mts': 'clean',
  'scripts/lib/main-red-lock-ownership.mts': 'clean',
  'scripts/lib/unlanded-upstream-guard.mts': 'clean',
  'scripts/lib/post-merge-full-sweep.mts': 'clean',
  'scripts/lib/post-merge-p0-widen.mts': 'clean',
  'scripts/check-post-merge-review.mts': 'clean',
  'scripts/opus-diff-review.mjs': 'clean',
  // Dispatch.
  'scripts/kovo-dispatch.mjs': 'clean',
  'scripts/check-worker-brief.mjs': 'clean',
  'scripts/lib/kovo-dispatch-kernel-review.mjs': 'clean',
  'scripts/lib/kovo-dispatch-kernel-overlap.mts': 'clean',
  'scripts/lib/kovo-dispatch-main-alone-probe.mts': 'clean',
  'scripts/lib/kernel-review-repro-gate-cli.mts': 'clean',
  'scripts/lib/deliverable-rules-ask.mts': 'clean',
  'scripts/lib/pre-enqueue-sharded.mts': 'clean',
  'scripts/check-oxfmt-changed.mjs': 'clean',
  'scripts/ci-auto-heal.mjs': 'clean',
  'scripts/kovo-steer.mts': 'clean',
  'scripts/pending-signoffs.mts': 'clean',
  // The pool.
  'scripts/run-batch.mjs': 'clean',
  'scripts/pool-scheduler.mjs': 'clean',
  'scripts/pool-exec.mjs': 'clean',
  // Timers, landing subscribers and audits.
  'scripts/coord-backlog.mts': 'clean',
  'scripts/coord-backlog-drainer.mts': 'clean',
  'scripts/lib/warm-farm-placement.mjs': 'clean', // the drainer's idle sweep loads it
  'scripts/fleet-saturation-check.mts': 'clean',
  'scripts/fleet-saturation-backfill.mts': 'clean',
  'scripts/perf-telemetry-digest.mts': 'clean',
  'scripts/next-council-gate.mjs': 'clean',
  'scripts/bug-hunt-gate.mjs': 'clean',
  'scripts/c103-recall-fuzzer-daemon.mts': 'clean',
  'scripts/recall-factory-watchdog.mts': 'clean',
  'scripts/recall-cliff-autopsy-to-backlog.mts': 'clean',
  'scripts/post-merge-kernel-fp-fuzz.mts': 'clean',
  'scripts/post-land-orchestrator.mts': 'clean',
  'scripts/sync-fleet-velocity.mts': 'clean',
  'scripts/sync-host-control-plane.mts': 'clean',
  'scripts/sync-priorities.mjs': 'clean',
  'scripts/durable-blob-sync.mts': 'clean',
  'scripts/single-read-diet-gate.mjs': 'clean',
  'scripts/stale-script-sweep.mts': 'clean',
  'scripts/run-babysitter.mjs': 'open',
  'scripts/velocity-watchdog.mjs': 'open', // only through run-babysitter.mjs, which another change cuts
  'tools/run-viewer/collect/pull-sweep.mts': 'clean',
  'tools/run-viewer/deploy/update-devbox.mts': 'clean',
}

const reach = JSON.parse(
  execFileSync(
    process.execPath,
    [
      '--experimental-vm-modules',
      '--no-warnings',
      join(REPO, 'tests/helpers/static-package-reach.mts'),
      REPO,
      ...Object.keys(ENTRY_POINTS),
    ],
    { encoding: 'utf8', maxBuffer: 64 << 20 },
  ),
) as Record<string, readonly Reach[]>
const chains = (entry: string): string[] =>
  reach[entry]!.map(r => `${r.target} via ${r.chain.join(' > ')}`)

test('no npm package is reachable by static imports from a script the merge host runs', () => {
  const reached = Object.entries(ENTRY_POINTS)
    .filter(([, state]) => state === 'clean')
    .flatMap(([entry]) => chains(entry))
  assert.deepEqual(reached, [])
})

test('an entry point marked open still reaches a package', () => {
  const closed = Object.entries(ENTRY_POINTS).filter(([e, s]) => s === 'open' && !chains(e).length)
  assert.deepEqual(closed, [], 'clean now: mark it so, and it stays clean')
})

test('every timer and landing subscriber of the host control plane is listed', () => {
  const plane = JSON.parse(readFileSync(join(REPO, 'scripts/host-control-plane.json'), 'utf8')) as {
    landingSubscribers: { script: string }[]
    guardianUnits: { script: string }[]
  }
  const run = [...plane.landingSubscribers, ...plane.guardianUnits].map(u => u.script)
  assert.ok(run.length > 0)
  const unlisted = run.filter(s => existsSync(join(REPO, s)) && !Object.hasOwn(ENTRY_POINTS, s))
  assert.deepEqual(unlisted, [])
})
