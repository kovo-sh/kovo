/**
 * A full pool behind a scripted `ssh`: every node answers the probe as loaded and holds one lease of this process (so
 * no job takes the progress floor), and a real dispatch over it has every job waiting until `free(node)`. Each ssh
 * start is one line of `ssh.log`.
 */
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { hermeticHostEnv } from './hermetic-host-env.ts'

const GB_KB = 1024 * 1024
/** Probe lines (pool-node-probe `parseRemoteProbe`): an idle node with room for ONE coding-worker, and a loaded one. */
const probeLine = (load: number) =>
  `${load} ${load} 1 ${20 * GB_KB} ${18 * GB_KB} 1 1 0 0 ${500 * GB_KB} 0 0 0`

export interface WaitingPool {
  readonly env: Record<string, string>
  readonly nodes: readonly string[]
  /** Hosts of the ssh starts so far, in order. */
  sshStarts(): string[]
  /** `node` goes idle and the lease that filled it is released (journaled, like any placer's release). */
  free(node: string): void
  /** From now on ssh to `node` never answers, as long as `root` is there. */
  hang(node: string): void
  /** From now on every ssh that started (it has read the node's load by then) answers only after `answer()`. */
  hold(): void
  answer(): void
  /** Leases other than the ones that fill the pool: `<node> <caller>`. */
  placed(): string[]
}

type LeaseOpts = { env: Record<string, string> }
const { releasePlacementLease, transactPlacement } = (await import(
  new URL('../../scripts/lib/pool-leases.mjs', import.meta.url).href
)) as {
  releasePlacementLease(id: string, o: LeaseOpts): boolean
  transactPlacement(o: LeaseOpts & Record<string, unknown>): { lease: { id: string } }
}

export function waitingPool(root: string, nodeCount: number): WaitingPool {
  const nodes = Array.from({ length: nodeCount }, (_, i) => `node-${i}`)
  const bin = join(root, 'bin')
  mkdirSync(bin, { recursive: true })
  const log = join(root, 'ssh.log')
  const ssh = join(bin, 'ssh')
  writeFileSync(
    ssh,
    `#!/bin/sh
for a; do [ "$prev" = -- ] && host=$a; prev=$a; done
if [ -e '${root}/free.'"$host" ]; then line='${probeLine(0)}'; else line='${probeLine(12)}'; fi
echo "$host" >> '${log}'
sleep 0.1
while [ -e '${root}/hang.'"$host" ] || [ -e '${root}/hold' ]; do sleep 0.02; done
echo "$line"
`,
    { mode: 0o755 },
  )
  const leases = join(root, 'pool-leases.json')
  const events = join(root, 'pool-events.jsonl')
  writeFileSync(events, '')
  const env = hermeticHostEnv(join(root, 'host'), {
    KOVO_SSH_BIN: ssh,
    KOVO_POOL_LEASES_PATH: leases,
    KOVO_POOL_EVENTS_PATH: events,
    KOVO_WORKTREES_DIR: join(root, 'wt'),
    KOVO_COMPUTE_POOL: JSON.stringify([
      { name: 'local', disabled: true },
      ...nodes.map(n => ({ name: n, host: n })),
    ]),
  })
  env.PATH = `${bin}:${env.PATH}`
  const fill = (node: string) =>
    transactPlacement({
      env,
      jobKind: 'coding-worker',
      select: () => ({ action: 'place', node, host: node, local: false }),
      lease: () => ({ pid: process.pid, caller: 'filler', ttlMs: 3_600_000 }),
    }).lease.id
  const fillers = new Map(nodes.map(n => [n, fill(n)]))
  // The fills are journaled too: the waiting jobs start from an empty journal.
  writeFileSync(events, '')
  return {
    env,
    nodes,
    sshStarts: () => (existsSync(log) ? readFileSync(log, 'utf8').split('\n').filter(Boolean) : []),
    free(node) {
      writeFileSync(join(root, `free.${node}`), '')
      releasePlacementLease(fillers.get(node)!, { env })
    },
    hang: node => writeFileSync(join(root, `hang.${node}`), ''),
    hold: () => writeFileSync(join(root, 'hold'), ''),
    answer: () => rmSync(join(root, 'hold')),
    placed: () =>
      (
        JSON.parse(readFileSync(leases, 'utf8')) as { leases: { node: string; caller: string }[] }
      ).leases
        .filter(l => l.caller !== 'filler')
        .map(l => `${l.node} ${l.caller}`),
  }
}

/**
 * A repository and the `--dag` manifest of `jobs` independent jobs: the argv of a real `kovo-dispatch.mjs`. Its
 * housekeeping was done a moment ago.
 */
export function dispatchArgs(root: string, env: Record<string, string>, jobs: number) {
  const repo = join(root, 'repo')
  writeFileSync(join(env.KOVO_STATE_DIR!, 'housekeeping.last-run'), '')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  writeFileSync(join(repo, 'scripts', 'kovo-dispatch.mjs'), '// fixture\n')
  writeFileSync(join(repo, 'scripts', 'kernel-manifest.json'), '{"files":["src/kernel.ts"]}\n')
  const init = 'git init -q -b main && git add -A && git commit -q -m init'
  const made = spawnSync('sh', ['-c', init], { cwd: repo, env, encoding: 'utf8' })
  if (made.status !== 0) throw new Error(`fixture repo: ${made.stderr}`)
  const promptFile = join(root, 'brief.md')
  writeFileSync(promptFile, 'Write the fixture note under docs/.\n')
  const manifest = join(root, 'jobs.json')
  const job = (_: unknown, i: number) => ({
    ...{ stream: `s${i}`, promptFile, model: 'opus', lease: [`docs/${i}.md`] },
  })
  writeFileSync(manifest, JSON.stringify({ jobs: Array.from({ length: jobs }, job) }))
  return { repo, argv: ['--dag', manifest, '--append-window-sec', '0', '--pool', 'remote'] }
}
