/**
 * Which selected tests of a merge gate have nothing to do with the kernel files its diff touches, so that a tests-only
 * machine may run them (tests-only-gate.mts). Kernel tests stay on Linux: a test counts as clear only when the gate's own
 * test selection (`computeImpactedTests`) knows its dependencies and finds none of the touched files among them, through
 * any number of helpers, programs it starts included. A test with an unknown dependency, a guard whose reach over the
 * repository nothing bounds, and a test outside the selection's inventory are not clear.
 *
 * Asked where the gate's plan is made: that checkout has the merged tree and a parser, and its import graph is cached.
 */
import { KERNEL_MANIFEST_REL, kernelLaneFilesTouched } from './kernel-lane.mts'
import { execFilePromise } from './pool-remote-run.mts'

/** `none`: the diff touches no kernel file. `unread`: nobody can say which tests are clear. */
export type KernelClear =
  | { readonly kind: 'none' }
  | { readonly kind: 'read'; readonly files: readonly string[] }
  | { readonly kind: 'unread'; readonly reason: string }

export async function gitOut(repo: string, args: readonly string[], ok: readonly number[] = [0]) {
  const r = await execFilePromise('git', ['-C', repo, ...args], {
    maxBuffer: Number.POSITIVE_INFINITY,
  })
  if (r.code === null || !ok.includes(r.code))
    throw new Error(`git ${args[0]}: ${r.stderr.trim() || r.error || `exit ${r.code}`}`)
  return r.stdout
}

/** The kernel-lane files of the gate's own diff, by the manifest it would land (a change of the manifest is one). */
export async function kernelFilesOf(repo: string, base: string, tip: string): Promise<string[]> {
  const [diff, manifest] = await Promise.all([
    gitOut(repo, ['diff', '--name-only', '--no-renames', '-z', base, tip]),
    gitOut(repo, ['show', `${tip}:${KERNEL_MANIFEST_REL}`]),
  ])
  const { files } = JSON.parse(manifest) as { files?: unknown }
  if (!Array.isArray(files)) throw new Error(`${KERNEL_MANIFEST_REL} at ${tip} lists no files`)
  return kernelLaneFilesTouched(diff.split('\0'), new Set(files.map(String)))
}

/** The clear ones of `tests` in the checkout `root` of the merged tip, whose batch starts at `base`. */
export async function kernelClearOf(
  root: string,
  base: string,
  tests: readonly string[],
): Promise<KernelClear> {
  try {
    const touched = await kernelFilesOf(root, base, 'HEAD')
    if (touched.length === 0) return { kind: 'none' }
    const { computeImpactedTests, importGraphSession, listFastTests } =
      await import('./test-impact.ts')
    const graphs = importGraphSession()
    const impact = computeImpactedTests(root, touched, {
      maxClosureRatio: 1,
      kernelScope: 'pre-enqueue-closure',
      env: {}, // a gate forced to run every test still knows what each of them reaches
      graphs,
    })
    if (impact.mode === 'full') return { kind: 'unread', reason: impact.reason }
    const known = new Set(listFastTests(root).universe)
    const { unboundedReach } = graphs.guards(root)
    for (const f of [...impact.closureTests, ...impact.opaqueTests, ...unboundedReach])
      known.delete(f)
    return { kind: 'read', files: tests.filter(f => known.has(f)) }
  } catch (err) {
    return { kind: 'unread', reason: String((err as Error)?.message ?? err).split('\n')[0] ?? '' }
  }
}

const isStrings = (v: unknown): v is string[] =>
  Array.isArray(v) && v.every(x => typeof x === 'string')

/** A pool node's answer; anything off-contract is `unread`. */
export function kernelClearFrom(v: unknown): KernelClear {
  const o = (v ?? {}) as Record<string, unknown>
  if (o.kind === 'none') return { kind: 'none' }
  if (o.kind === 'read' && isStrings(o.files)) return { kind: 'read', files: o.files }
  const reason = o.kind === 'unread' && typeof o.reason === 'string' ? o.reason : 'off contract'
  return { kind: 'unread', reason }
}
