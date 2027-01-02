/**
 * Which Docker suites a diff runs before it lands. merge-stream.sh `run_docker_fidelity` asks, for the check before
 * queueing and for the landing alike.
 *
 * GitHub runs most suites on every commit of `main` (.github/workflows/verify.yml). Such a suite runs before a landing only
 * when the diff is about it: it changes the suite file, a file the suite imports itself, or what its worker image is built
 * from. A type-only import does not count: nothing of it is left at run time, and the type check covers it.
 *
 * A suite that GitHub does not run (it needs KVM or Podman, or no step there starts it) has no second chance, so its wide
 * path rule starts it as well: `WARM_FORK_PATHS` or `CONTAINER_POOL_PATHS`. Which ones these are is read from the workflow
 * and from the tags in the suite's header, never from a list.
 *
 *   node scripts/lib/docker-suite-pick.mts --repo <dir> --boundary <suite> --pool <suite> --base <sha> --tip <sha>
 *   node scripts/lib/docker-suite-pick.mts --repo <dir> --boundary <suite> --pool <suite> --list <sha>
 *
 * The changed paths are read from stdin. `--boundary` and `--pool` name the two suites without an images tag: that of the
 * worker container's boundary and that of container reuse. Both run on the worker image of the tree under test.
 * Prints `<group><tab><suite><tab><image> ...<tab><path>,...` per suite to run, the paths being why. `--list` prints
 * `<github|before_landing><tab><suite>` for every suite. Exit: 0, NO_TAGGED_SUITE_EXIT, anything else no answer.
 */
import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { posix } from 'node:path'
import { parseArgs } from 'node:util'
import { plainDockerSuites, SUITE_FILES } from './mac-docker-suites.mts'
import { scanSource } from './test-impact-scan.mts'

const WORKFLOW = '.github/workflows/verify.yml'
const TREE_IMAGE = 'kovo-worker:tree'
const WORKER_DOCKERFILE = 'worker/Dockerfile'
const IMAGES_TAG_RE = /^ \* @landing-docker-images (.+)$/m
const NEEDS_TAG_RE = /^ \* @landing-requires-(?:kvm|podman)$/m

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

/** A lab fork file changed and no suite carries the tag at either end. merge-stream.sh knows it by number. */
const NO_TAGGED_SUITE_EXIT = 3

/** The order in which merge-stream.sh runs them. */
type Group = 'tagged' | 'pool' | 'boundary'
interface Suite {
  readonly group: Group
  readonly file: string
  readonly images: string
}
/** The suites that carry no images tag. */
interface Untagged {
  readonly boundary: string
  readonly pool: string
}
interface PickedSuite extends Suite {
  /** The changed paths that start it. */
  readonly touched: readonly string[]
}

function git(
  repo: string,
  args: readonly string[],
  okExits: readonly number[],
  input = '',
): Buffer {
  const r = spawnSync('git', ['-C', repo, ...args], { input, maxBuffer: Number.POSITIVE_INFINITY })
  if (r.status === null || !okExits.includes(r.status))
    throw new Error(`git ${args[0]}: ${r.stderr?.toString() || String(r.error ?? r.signal)}`)
  return r.stdout
}

/** The text of each `<rev>:<path>` that exists. */
function readBlobs(repo: string, names: readonly string[]): ReadonlyMap<string, string> {
  const out = git(repo, ['cat-file', '--batch'], [0], names.map(n => `${n}\n`).join(''))
  const texts = new Map<string, string>()
  let at = 0
  for (const name of names) {
    const end = out.indexOf(10, at)
    const size = / blob (\d+)$/.exec(out.toString('utf8', at, end))?.[1]
    at = end + 1
    if (size === undefined) continue
    texts.set(name, out.toString('utf8', at, at + Number(size)))
    at += Number(size) + 1
  }
  return texts
}

/** Every suite of these commits. A tag at any of them counts, so a diff that untags or deletes a suite answers for it. */
function readSuites(repo: string, revs: readonly string[], { boundary, pool }: Untagged) {
  const args = ['grep', '-l', '-G', '-e', '^ [*] @landing-docker-images ', ...revs]
  const tagged = git(repo, [...args, '--', ...SUITE_FILES], [0, 1]).toString('utf8')
  const files = new Set(
    tagged
      .split('\n')
      .filter(Boolean)
      .map(hit => hit.slice(hit.indexOf(':') + 1)),
  )
  const all = [...files, pool, boundary, WORKFLOW, WORKER_DOCKERFILE]
  const blobs = readBlobs(
    repo,
    revs.flatMap(rev => all.map(file => `${rev}:${file}`)),
  )
  const textsOf = (file: string): readonly string[] => [
    ...new Set(revs.flatMap(rev => blobs.get(`${rev}:${file}`) ?? [])),
  ]
  const suites: Suite[] = [...files].map(file => ({
    ...{ group: 'tagged', file },
    images: textsOf(file)
      .flatMap(text => IMAGES_TAG_RE.exec(text)?.[1] ?? [])
      .at(-1)!,
  }))
  suites.push({ group: 'pool', file: pool, images: TREE_IMAGE })
  suites.push({ group: 'boundary', file: boundary, images: TREE_IMAGE })
  return { suites, textsOf, workflow: blobs.get(`${revs.at(-1)}:${WORKFLOW}`) ?? '' }
}

/** The suites that a step of the workflow runs with the switch that turns a skip into a failure. */
function suitesOnGitHub(workflow: string, plain: Iterable<string>): ReadonlySet<string> {
  const found = new Set<string>()
  for (const step of workflow.replace(/^\s*#.*$/gm, '').split(/^ +- (?=\w+:)/m)) {
    if (!/^ +KOVO_REQUIRE_DOCKER_TESTS: '1'$/m.test(step)) continue
    if (step.includes('$(node scripts/lib/mac-docker-suites.mts)'))
      for (const s of plain) found.add(s)
    for (const [, suite] of step.matchAll(/\bnode --test (tests\/\S+)/g)) found.add(suite!)
  }
  return found
}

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

const directImports = (suite: string, text: string): readonly string[] =>
  scanSource(text, true)
    .deps.filter(dep => dep.kind === 'import' && dep.spec.startsWith('.'))
    .map(dep => posix.join(posix.dirname(suite), dep.spec))

/** The suites of both commits, and those of them that GitHub runs. */
function surveySuites(repo: string, revs: readonly string[], untagged: Untagged) {
  const read = readSuites(repo, revs, untagged)
  let onGitHub: ReadonlySet<string> | undefined // read when a suite first needs it: most diffs are about none
  const gitHubRuns = ({ file }: Suite): boolean => {
    onGitHub ??= suitesOnGitHub(read.workflow, plainDockerSuites(repo, revs).keys())
    return onGitHub.has(file) && !read.textsOf(file).some(text => NEEDS_TAG_RE.test(text))
  }
  return { ...read, gitHubRuns }
}

/** `no_tagged_suite`: a lab fork file changed, and nothing is there to check it. */
function pickDockerSuites(
  repo: string,
  [base, tip]: readonly [string, string],
  untagged: Untagged,
  changed: readonly string[],
): readonly PickedSuite[] | 'no_tagged_suite' {
  const { suites, textsOf, gitHubRuns } = surveySuites(repo, [base, tip], untagged)
  const inImage = isWorkerImageFile(textsOf(WORKER_DOCKERFILE))
  const tagged = new Set(suites.filter(s => s.group === 'tagged').map(s => s.file))
  if (tagged.size === 0 && changed.some(path => WARM_FORK_PATHS.test(path)))
    return 'no_tagged_suite'

  const names = changed.map(path => posix.basename(path))
  const about = (suite: Suite): readonly string[] => {
    // Only a text that names a changed file is scanned: nearly every diff names none.
    const texts = textsOf(suite.file).filter(text => names.some(name => text.includes(name)))
    const imports = new Set(texts.flatMap(text => directImports(suite.file, text)))
    const treeImage = suite.images.split(' ').includes(TREE_IMAGE)
    return changed.filter(
      path =>
        path === suite.file ||
        imports.has(path) ||
        (treeImage && inImage(path)) ||
        (suite.group === 'boundary' && SHIPPED_DOCKER_FILES.has(path)),
    )
  }
  const wide = (suite: Suite): readonly string[] =>
    suite.group === 'pool'
      ? changed.filter(path => path === suite.file || CONTAINER_POOL_PATHS.has(path))
      : changed.filter(path => WARM_FORK_PATHS.test(path) || tagged.has(path))
  const touchedBy = (suite: Suite): readonly string[] => {
    const narrow = about(suite)
    if (suite.group === 'boundary') return narrow
    const kept = wide(suite)
    if (kept.length === 0 || gitHubRuns(suite)) return narrow
    return changed.filter(path => narrow.includes(path) || kept.includes(path))
  }
  return suites.flatMap(suite => {
    const touched = touchedBy(suite)
    return touched.length > 0 ? [{ ...suite, touched }] : []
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
  const picked = pickDockerSuites(repo, [base!, tip!], untagged, changed)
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
