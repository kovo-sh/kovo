/**
 * Which Docker suites a diff runs before it lands. merge-stream.sh `run_docker_fidelity` asks, for the check before
 * queueing and for the landing alike.
 *
 * GitHub runs most suites on every commit of `main` (.github/workflows/verify.yml). Such a suite runs before a landing only
 * when the diff is about it: it changes the suite file, a file the suite imports itself, or what its worker image is built
 * from. An `import(name)` counts for the files that the code says it can load (docker-suite-links.mts), and for every file
 * when it does not say. A type-only import does not count: nothing of it is left at run time, and the type check covers it.
 *
 * A suite that GitHub does not run (it needs KVM or Podman, or no step there starts it) has no second chance, so its wide
 * path rule starts it as well: `WARM_FORK_PATHS` or `CONTAINER_POOL_PATHS`. So does a changed kernel file that its imports
 * lead to at any distance: such a suite may assert what the kernel confirms. Only the kernel counts so far off: with every
 * file, 200 landings of `main` would have started 899 suites instead of 379. Which suites these are is read from the
 * workflow and from the tags in the suite's header, never from a list.
 *
 *   node scripts/lib/docker-suite-pick.mts --repo <dir> --boundary <suite> --pool <suite> --base <sha> --tip <sha>
 *   node scripts/lib/docker-suite-pick.mts --repo <dir> --boundary <suite> --pool <suite> --list <sha>
 *
 * The changed paths are read from stdin. `--boundary` and `--pool` name the two suites without an images tag: that of the
 * worker container's boundary and that of container reuse. Both run on the worker image of the tree under test.
 * Prints `<group><tab><suite><tab><image> ...<tab><path>,...` per suite to run, the paths being why. `--list` prints
 * `<github|before_landing><tab><suite>` for every suite. Exit: 0, NO_TAGGED_SUITE_EXIT, anything else no answer.
 *
 * The pick needs the TypeScript parser (docker-suite-pick-op.mts). A checkout with npm packages answers itself, also where
 * the registry parks the host: a pick is no heavy work, and a busy pool must not hold it up. The merge host, which has no
 * packages, asks a pool node. No node or no answer there is no answer here.
 */
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { resolve } from 'node:path'
import { parseArgs } from 'node:util'
import type { Picked, PickedSuite, PickRequest } from './docker-suite-pick-op.mts'
import { type Group, surveySuites } from './docker-suite-survey.mts'
import { hostPackagesMissing } from './link-worktree-deps.mts'
import { type PoolOpAnswer, runPoolOp } from './pool-op.mts'

const require = createRequire(import.meta.url)

/** A lab fork file changed and no suite carries the tag at either end. merge-stream.sh knows it by number. */
const NO_TAGGED_SUITE_EXIT = 3

const GROUPS: readonly unknown[] = ['tagged', 'pool', 'boundary'] satisfies readonly Group[]
const isPicked = (v: unknown): v is PickedSuite => {
  const { group, file, images, touched } = (v ?? {}) as Record<keyof PickedSuite, unknown>
  return (
    GROUPS.includes(group) &&
    [file, images].every(s => typeof s === 'string' && s !== '') &&
    Array.isArray(touched) &&
    touched.length > 0 &&
    touched.every(path => typeof path === 'string')
  )
}

function askPick(repo: string, request: PickRequest): PoolOpAnswer<Picked> {
  const here = (): Picked =>
    (
      require('./docker-suite-pick-op.mts') as typeof import('./docker-suite-pick-op.mts')
    ).pickDockerSuites(repo, request)
  if (!hostPackagesMissing(resolve(import.meta.dirname, '../..')))
    return { kind: 'answered', value: here() }
  return runPoolOp<Picked>({
    label: 'docker-suite-pick',
    script: 'scripts/lib/docker-suite-pick-op.mts',
    input: request,
    repo,
    tree: 'none',
    refs: [request.base, request.tip],
    waitForCapacity: true,
    here,
    decode: v => (v === 'no_tagged_suite' || (Array.isArray(v) && v.every(isPicked)) ? v : null),
  })
}

function main(): number {
  const { values: o } = parseArgs({
    options: {
      ...{ repo: { type: 'string' }, base: { type: 'string' }, tip: { type: 'string' } },
      ...{ list: { type: 'string' }, boundary: { type: 'string' }, pool: { type: 'string' } },
    },
  })
  const { repo, boundary, pool, list, base, tip } = o
  if (!repo || !boundary || !pool || (!list && !(base && tip))) {
    process.stderr.write(
      'usage: docker-suite-pick.mts --repo <dir> --boundary <suite> --pool <suite> (--base <sha> --tip <sha> | --list <sha>)\n',
    )
    return 2
  }
  const untagged = { boundary, pool }
  if (list) {
    const { suites, gitHubRuns } = surveySuites(repo, [list], untagged)
    for (const s of suites)
      process.stdout.write(`${gitHubRuns(s) ? 'github' : 'before_landing'}\t${s.file}\n`)
    return 0
  }
  const changed = readFileSync(0, 'utf8').split('\n').filter(Boolean)
  const answer = askPick(repo, { base: base!, tip: tip!, untagged, changed })
  if (answer.kind === 'no_verdict') {
    process.stderr.write(`docker-suite-pick: ${answer.reason}\n`)
    return 1
  }
  const picked = answer.value
  if (picked === 'no_tagged_suite') {
    process.stderr.write(
      "merge-stream: no test carries '@landing-docker-images '; failing closed\n",
    )
    return NO_TAGGED_SUITE_EXIT
  }
  for (const { group, file, images, touched } of picked)
    process.stdout.write(`${[group, file, images, touched.join(',')].join('\t')}\n`)
  return 0
}

if (import.meta.main) process.exitCode = main()
