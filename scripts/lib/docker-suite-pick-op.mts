/**
 * Which Docker suites a diff runs: the rules are in docker-suite-pick.mts, which asks. What a suite loads by a name put
 * together at run time takes the TypeScript parser to tell, and some suites do so. Run through pool-op.mts, so the merge
 * host, which has no npm packages, gets the answer of a pool node.
 */
import { posix } from 'node:path'
import { CommitImports } from './docker-suite-links.mts'
import {
  type Suite,
  surveySuites,
  TREE_IMAGE,
  type Untagged,
  WORKER_DOCKERFILE,
} from './docker-suite-survey.mts'
import { poolOpMain } from './pool-op-main.mts'
import { KERNEL_DIRS } from './test-impact.ts'

/** A lab fork or VM snapshot file: every tagged suite that GitHub does not run. */
const WARM_FORK_PATHS = new RegExp(
  `^(?:${[
    String.raw`src/server/lab-runner\.ts`,
    String.raw`src/server/runtime/lab/(?:vm/.+|sandbox-rule-(?:vm|image-stage)|lab-fork-(?:shared-mounts|launch-pipeline|cloned-server[^/]*|pg-server|mysql-server|coordinator|snapshot[^/]*))\.ts`,
    String.raw`packages/cli/src/runtime/(?:qmp|vm-(?:artifacts|manifests|download|archive))\.mjs`,
    String.raw`tests/helpers/(?:fork-real-db-lab|vm-host-artifacts)\.ts`,
  ].join('|')})$`,
)
/** Container reuse: a wipe that refuses every container only shows up in a real one. */
const CONTAINER_POOL_PATHS: ReadonlySet<string> = new Set([
  'src/server/orchestration/judged-attorney-sandbox.ts',
  'src/server/engine/worker-shell-pool.ts',
  'src/server/engine/coding-swarm/seam-workspace.ts',
])
/** The boundary suite also compares the shipped image, compose and seccomp files. */
const SHIPPED_DOCKER_FILES: ReadonlySet<string> = new Set([
  'Dockerfile',
  'docker-compose.yml',
  'docker/chromium-seccomp.json',
  'packages/cli/assets/chromium-seccomp.json',
  'packages/cli/assets/docker-compose.yml',
])

export interface PickedSuite extends Suite {
  /** The changed paths that start it. */
  readonly touched: readonly string[]
}

export interface PickRequest {
  /** Commit ids, not names: a pool node has other branches. */
  readonly base: string
  readonly tip: string
  readonly untagged: Untagged
  readonly changed: readonly string[]
}
/** `no_tagged_suite`: a lab fork file changed, and nothing is there to check it. */
export type Picked = readonly PickedSuite[] | 'no_tagged_suite'

/** What the worker image is built from: its Dockerfile, the ignore file and each source of a COPY. */
function isWorkerImageFile(dockerfiles: readonly string[]): (path: string) => boolean {
  const sources = dockerfiles.flatMap(text =>
    [...text.replace(/\\\n/g, ' ').matchAll(/^(?:COPY|ADD)\s+(.+)$/gim)].flatMap(([, rest]) =>
      /(?:^|\s)--from=/.test(rest!)
        ? []
        : rest!
            .split(/\s+/)
            .filter(word => word && !word.startsWith('--'))
            .slice(0, -1),
    ),
  )
  // Of a pattern, the folder it is in.
  const paths = sources.map(s => posix.join('worker', /[*?[]/.test(s) ? posix.dirname(s) : s))
  return path =>
    path === WORKER_DOCKERFILE ||
    path === 'worker/.dockerignore' ||
    paths.some(p => path === p || path.startsWith(`${p.replace(/\/$/, '')}/`))
}

export function pickDockerSuites(
  repo: string,
  { base, tip, untagged, changed }: PickRequest,
): Picked {
  const { suites, textsOf, gitHubRuns } = surveySuites(repo, [base, tip], untagged)
  const inImage = isWorkerImageFile(textsOf(WORKER_DOCKERFILE))
  const tagged = new Set(suites.filter(s => s.group === 'tagged').map(s => s.file))
  if (tagged.size === 0 && changed.some(path => WARM_FORK_PATHS.test(path)))
    return 'no_tagged_suite'

  const suiteFiles = suites.map(suite => suite.file)
  const commits = [...new Set([base, tip])].map(rev => new CommitImports(repo, rev, suiteFiles))
  const about = (suite: Suite): readonly string[] => {
    const own = commits.map(commit => commit.of(suite.file))
    const imports = new Set(own.flatMap(({ files }) => files))
    const unknown = own.some(found => found.unknown)
    const treeImage = suite.images.split(' ').includes(TREE_IMAGE)
    return changed.filter(
      path =>
        path === suite.file ||
        unknown ||
        imports.has(path) ||
        (treeImage && inImage(path)) ||
        (suite.group === 'boundary' && SHIPPED_DOCKER_FILES.has(path)),
    )
  }
  const wide = (suite: Suite): readonly string[] =>
    suite.group === 'pool'
      ? changed.filter(path => path === suite.file || CONTAINER_POOL_PATHS.has(path))
      : changed.filter(path => WARM_FORK_PATHS.test(path) || tagged.has(path))
  const kernel = changed.filter(path => KERNEL_DIRS.some(dir => path.startsWith(`${dir}/`)))
  const kernelOf = (suite: Suite): readonly string[] => {
    if (kernel.length === 0) return []
    const led = commits.map(commit => commit.reach(suite.file))
    return kernel.filter(path => led.some(({ files, unknown }) => unknown || files.has(path)))
  }
  const touchedBy = (suite: Suite): readonly string[] => {
    const narrow = about(suite)
    if (suite.group === 'boundary') return narrow
    if (gitHubRuns(suite)) return narrow
    const kept = [...wide(suite), ...kernelOf(suite)]
    return changed.filter(path => narrow.includes(path) || kept.includes(path))
  }
  return suites.flatMap(suite => {
    const touched = touchedBy(suite)
    return touched.length > 0 ? [{ ...suite, touched }] : []
  })
}

poolOpMain(import.meta.url, pickDockerSuites)
