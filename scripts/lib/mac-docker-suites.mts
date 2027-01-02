/**
 * The plain Docker suites: those that any Linux with a Docker daemon and their images can run. The tags in a suite's header
 * say it, never a list of names: `@landing-docker-images <ref> ...`, without `@landing-requires-kvm`, without
 * `@landing-requires-podman` and without the worker image of the tree under test (`kovo-worker:tree`, which a node builds).
 *
 * Read by mac-docker-group.mts (what a Mac's VM may run), by the amd64 run on `main` (.github/workflows/verify.yml) and by
 * the search for the landing that broke one (find-red-culprit.mts).
 *
 *   node scripts/lib/mac-docker-suites.mts
 *
 * Prints `<suite><tab><image> ...` per plain suite of the checkout's commit. Exit: 0, 1 git failed or there is none.
 */
import { spawnSync } from 'node:child_process'

/** Starts every tag line; the same lines as merge-stream.sh `WARM_FORK_SUITE_TAG` and its two needs tags. */
const TAG_RE = '^ [*] @landing-'
const IMAGES = ' * @landing-docker-images '
/** Where a tagged suite may be, as git pathspecs; the same as merge-stream.sh `WARM_FORK_SUITE_FILES`. */
const SUITE_FILES = ['tests/*.test.ts', 'tests/*.test.mjs'] as const
/** What keeps a tagged suite from being plain. */
type SuiteNeed = 'KVM' | 'Podman' | 'the worker image of its tree'
const NEEDS: ReadonlyMap<string, SuiteNeed> = new Map([
  [' * @landing-requires-kvm', 'KVM'],
  [' * @landing-requires-podman', 'Podman'],
])
const TREE_IMAGE = 'kovo-worker:tree'

/** A tagged suite; a plain one has no `needs`. */
interface DockerSuite {
  readonly images: readonly string[]
  readonly needs: ReadonlySet<SuiteNeed>
}

/**
 * Every tagged suite, its images at the last of `revs` that has it. A tag at any of `revs` counts, as in the landing's lane: a
 * diff that untags a suite still answers for what it needed.
 */
export function dockerSuites(
  repo: string,
  revs: readonly string[],
): ReadonlyMap<string, DockerSuite> {
  const suites = new Map<string, { images: readonly string[]; needs: Set<SuiteNeed> }>()
  for (const rev of revs) {
    const args = ['-C', repo, 'grep', '-G', '-e', TAG_RE, rev, '--', ...SUITE_FILES]
    const r = spawnSync('git', args, { encoding: 'utf8', maxBuffer: Number.POSITIVE_INFINITY })
    if (r.status !== 0 && r.status !== 1)
      throw new Error(`git grep at ${rev}: ${r.stderr || String(r.error ?? r.signal)}`)
    for (const hit of r.stdout.split('\n').filter(Boolean)) {
      const rest = hit.slice(rev.length + 1)
      const at = rest.indexOf(':')
      const [suite, line] = [rest.slice(0, at), rest.slice(at + 1)]
      const need = NEEDS.get(line)
      if (!need && !line.startsWith(IMAGES)) continue
      const row = suites.get(suite) ?? { images: [], needs: new Set() }
      suites.set(suite, row)
      if (need) {
        row.needs.add(need)
        continue
      }
      row.images = line.slice(IMAGES.length).split(' ').filter(Boolean)
      if (row.images.includes(TREE_IMAGE)) row.needs.add('the worker image of its tree')
    }
  }
  return suites
}

/** Plain suite -> its images. */
export const plainDockerSuites = (
  repo: string,
  revs: readonly string[],
): ReadonlyMap<string, readonly string[]> =>
  new Map(
    [...dockerSuites(repo, revs)].flatMap(([suite, { images, needs }]) =>
      needs.size === 0 ? [[suite, images] as const] : [],
    ),
  )

if (import.meta.main) {
  const suites = plainDockerSuites(process.cwd(), ['HEAD'])
  for (const [suite, images] of suites) process.stdout.write(`${suite}\t${images.join(' ')}\n`)
  if (suites.size === 0) process.exitCode = 1
}
