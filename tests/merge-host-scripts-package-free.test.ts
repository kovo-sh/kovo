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

/** Every script the merge host starts. */
const ENTRY_POINTS: readonly string[] = [
  // The merge train.
  'scripts/merge-queue-daemon.mjs',
  'scripts/merge-batch.mjs',
  'scripts/lib/merge-train-queue.mjs',
  'scripts/lib/merge-train-land.mts',
  'scripts/lib/merge-train-queued-recheck.mts',
  'scripts/lib/merge-train-kernel-review.mts',
  'scripts/lib/merge-train-manifest-conflict.mts',
  'scripts/lib/merge-train-compose-child.mts',
  'scripts/lib/merge-docker-suite.mts',
  'scripts/lib/docker-suite-pick.mts', // merge-stream.sh runs it for every landing
  'scripts/lib/mac-docker-group.mts',
  'scripts/lib/main-red-lock-ownership.mts',
  'scripts/lib/unlanded-upstream-guard.mts',
  'scripts/lib/post-merge-full-sweep.mts',
  'scripts/lib/post-merge-p0-widen.mts',
  'scripts/check-post-merge-review.mts',
  'scripts/opus-diff-review.mjs',
  'scripts/prove-review.mts',
  // Dispatch.
  'scripts/kovo-dispatch.mjs',
  'scripts/check-worker-brief.mjs',
  'scripts/lib/kovo-dispatch-kernel-review.mjs',
  'scripts/lib/kovo-dispatch-kernel-overlap.mts',
  'scripts/lib/kovo-dispatch-main-alone-probe.mts',
  'scripts/lib/kernel-review-repro-gate-cli.mts',
  'scripts/lib/deliverable-rules-ask.mts',
  'scripts/lib/pre-enqueue-sharded.mts',
  'scripts/check-oxfmt-changed.mjs',
  'scripts/ci-auto-heal.mjs',
  'scripts/find-red-culprit.mts',
  'scripts/kovo-steer.mts',
  'scripts/pending-signoffs.mts',
  // The pool.
  'scripts/run-batch.mjs',
  'scripts/pool-scheduler.mjs',
  'scripts/pool-exec.mjs',
  'scripts/pool-drift-sync-cron.mts',
  'scripts/kovo-pool-sync.mjs',
  'scripts/sync-remote-main.mjs',
  // Timers, landing subscribers and audits.
  'scripts/coord-backlog.mts',
  'scripts/coord-backlog-drainer.mts',
  'scripts/lib/warm-farm-placement.mjs', // the drainer's idle sweep loads it
  'scripts/fleet-saturation-check.mts',
  'scripts/fleet-saturation-backfill.mts',
  'scripts/perf-telemetry-digest.mts',
  'scripts/next-council-gate.mjs',
  'scripts/bug-hunt-gate.mjs',
  'scripts/c103-recall-fuzzer-daemon.mts',
  'scripts/recall-factory-watchdog.mts',
  'scripts/regular-look.mts',
  'scripts/lab-neon-pin-drift.mts', // regular-look.mts runs it here
  'scripts/recall-cliff-autopsy-to-backlog.mts',
  'scripts/post-merge-kernel-fp-fuzz.mts',
  'scripts/post-land-orchestrator.mts',
  'scripts/sync-fleet-velocity.mts',
  'scripts/sync-host-control-plane.mts',
  'scripts/sync-priorities.mjs',
  'scripts/durable-blob-sync.mts',
  'scripts/single-read-diet-gate.mjs',
  'scripts/stale-script-sweep.mts',
  'scripts/run-babysitter.mjs',
  'scripts/velocity-watchdog.mjs',
  'tools/run-viewer/collect/pull-sweep.mts',
  'tools/run-viewer/deploy/update-devbox.mts',
]

const reach = JSON.parse(
  execFileSync(
    process.execPath,
    [
      '--experimental-vm-modules',
      '--no-warnings',
      join(REPO, 'tests/helpers/static-package-reach.mts'),
      REPO,
      ...ENTRY_POINTS,
    ],
    { encoding: 'utf8', maxBuffer: 64 << 20 },
  ),
) as Record<string, readonly Reach[]>
const chains = (entry: string): string[] =>
  reach[entry]!.map(r => `${r.target} via ${r.chain.join(' > ')}`)

test('no npm package is reachable by static imports from a script the merge host runs', () => {
  assert.deepEqual(ENTRY_POINTS.flatMap(chains), [])
})

test('every timer and landing subscriber of the host control plane is listed', () => {
  const plane = JSON.parse(readFileSync(join(REPO, 'scripts/host-control-plane.json'), 'utf8')) as {
    landingSubscribers: { script: string }[]
    guardianUnits: { script: string }[]
  }
  const run = [...plane.landingSubscribers, ...plane.guardianUnits].map(u => u.script)
  assert.ok(run.length > 0)
  const unlisted = run.filter(s => existsSync(join(REPO, s)) && !ENTRY_POINTS.includes(s))
  assert.deepEqual(unlisted, [])
})
