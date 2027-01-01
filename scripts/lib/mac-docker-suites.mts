/**
 * The plain Docker suites: those that any Linux with a Docker daemon and their images can run. The tags in a suite's header
 * say it, never a list of names: `@landing-docker-images <ref> ...`, without `@landing-requires-kvm`, without
 * `@landing-requires-podman` and without the worker image of the tree under test (`kovo-worker:tree`, which a node builds).
 *
 * Read by mac-docker-group.mts (what a Mac's VM may run) and by the amd64 run on `main` (.github/workflows/verify.yml).
 *
 *   node scripts/lib/mac-docker-suites.mts
 *
 * Prints `<suite><tab><image> ...` per plain suite of the checkout's commit. Exit: 0, 1 git failed or there is none.
 */
import { spawnSync } from 'node:child_process'

/** Starts every tag line; the same lines as docker-suite-pick.mts and the two needs tags of merge-stream.sh. */
const TAG_RE = '^ [*] @landing-'
const IMAGES = ' * @landing-docker-images '
const NEEDS = [' * @landing-requires-kvm', ' * @landing-requires-podman']
const TREE_IMAGE = 'kovo-worker:tree'

/**
 * Suite -> images, at the last of `revs` that has the suite. A tag at any of `revs` counts, as in the landing's lane: a diff
 * that untags a suite still answers for what it needed.
 */
export function plainDockerSuites(
  repo: string,
  revs: readonly string[],
): ReadonlyMap<string, readonly string[]> {
  const images = new Map<string, readonly string[]>()
  const barred = new Set<string>()
  for (const rev of revs) {
    const args = ['-C', repo, 'grep', '-G', '-e', TAG_RE, rev, '--', 'tests/*.test.ts']
    const r = spawnSync('git', args, { encoding: 'utf8', maxBuffer: Number.POSITIVE_INFINITY })
    if (r.status !== 0 && r.status !== 1)
      throw new Error(`git grep at ${rev}: ${r.stderr || String(r.error ?? r.signal)}`)
    for (const hit of r.stdout.split('\n').filter(Boolean)) {
      const rest = hit.slice(rev.length + 1)
      const at = rest.indexOf(':')
      const [suite, line] = [rest.slice(0, at), rest.slice(at + 1)]
      if (NEEDS.includes(line)) barred.add(suite)
      if (!line.startsWith(IMAGES)) continue
      const refs = line.slice(IMAGES.length).split(' ').filter(Boolean)
      if (refs.includes(TREE_IMAGE)) barred.add(suite)
      images.set(suite, refs)
    }
  }
  for (const suite of barred) images.delete(suite)
  return images
}

if (import.meta.main) {
  const suites = plainDockerSuites(process.cwd(), ['HEAD'])
  for (const [suite, images] of suites) process.stdout.write(`${suite}\t${images.join(' ')}\n`)
  if (suites.size === 0) process.exitCode = 1
}
