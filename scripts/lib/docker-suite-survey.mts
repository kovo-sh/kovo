/**
 * The Docker suites of some commits and where each one runs, read from git, the tags in their headers and the workflow.
 * It needs no npm package, so the merge host reads it itself (docker-suite-pick.mts `--list`).
 */
import { git, readBlobs } from './commit-blobs.mts'
import { plainDockerSuites, SUITE_FILES } from './mac-docker-suites.mts'

const WORKFLOW = '.github/workflows/verify.yml'
export const TREE_IMAGE = 'kovo-worker:tree'
export const WORKER_DOCKERFILE = 'worker/Dockerfile'
const IMAGES_TAG_RE = /^ \* @landing-docker-images (.+)$/m
const NEEDS_TAG_RE = /^ \* @landing-requires-(?:kvm|podman)$/m

/** The order in which merge-stream.sh runs them. */
export type Group = 'tagged' | 'pool' | 'boundary'
export interface Suite {
  readonly group: Group
  readonly file: string
  readonly images: string
}
/** The suites that carry no images tag. */
export interface Untagged {
  readonly boundary: string
  readonly pool: string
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

/** The suites of both commits, and those of them that GitHub runs. */
export function surveySuites(repo: string, revs: readonly string[], untagged: Untagged) {
  const read = readSuites(repo, revs, untagged)
  let onGitHub: ReadonlySet<string> | undefined // read when a suite first needs it: most diffs are about none
  const gitHubRuns = ({ file }: Suite): boolean => {
    onGitHub ??= suitesOnGitHub(read.workflow, plainDockerSuites(repo, revs).keys())
    return onGitHub.has(file) && !read.textsOf(file).some(text => NEEDS_TAG_RE.test(text))
  }
  return { ...read, gitHubRuns }
}
