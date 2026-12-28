/**
 * The clean-up of a test on a real container engine. It asks the engine by label, never a compose file: `t.after` hooks run
 * in the order they were registered, so the test's folder may be gone, and a hook that throws skips the ones after it.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'

const KINDS = [
  { kind: 'container', all: ['--all'], rm: ['--force', '--volumes'] },
  { kind: 'volume', all: [], rm: ['--force'] },
  { kind: 'network', all: [], rm: [] },
] as const

/** The label Docker Compose puts on everything of `project`. */
export const composeProjectLabel = (project: string): string =>
  `com.docker.compose.project=${project}`

/**
 * Removes every container, volume and network that carries one of `labels` (`key=value`), and the `images` (`name:tag`).
 * It tries all of them whatever fails, then throws when a call failed or when something is left.
 */
export function removeEngineLeftovers(
  bin: string,
  made: { readonly labels: readonly string[]; readonly images: readonly string[] },
): void {
  const problems: string[] = []
  const engine = (args: readonly string[]): string => {
    const out = spawnSync(bin, [...args], { encoding: 'utf8', timeout: 60_000 })
    if (out.status !== 0)
      problems.push(`${bin} ${args.join(' ')}: ${out.error ?? out.stderr.trim()}`)
    return out.stdout ?? ''
  }
  const ids = (args: readonly string[]): string[] => [
    ...new Set(engine(args).split('\n').filter(Boolean)),
  ]
  const steps = [
    ...KINDS.flatMap(({ kind, all, rm }) =>
      made.labels.map(label => ({
        what: `${kind} with ${label}`,
        list: [kind, 'ls', ...all, '--quiet', '--filter', `label=${label}`],
        remove: (found: string[]) => [kind, 'rm', ...rm, ...found],
      })),
    ),
    ...made.images.map(ref => ({
      what: `image ${ref}`,
      list: ['image', 'ls', '--quiet', '--filter', `reference=${ref}`],
      remove: () => ['image', 'rm', '--force', ref],
    })),
  ]
  for (const { list, remove } of steps) {
    const found = ids(list)
    if (found.length > 0) engine(remove(found))
  }
  for (const { what, list } of steps)
    for (const id of ids(list)) problems.push(`left behind: ${what} (${id})`)
  assert.deepEqual(problems, [], 'the test removes everything it made on the engine')
}
