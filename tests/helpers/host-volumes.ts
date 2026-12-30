/**
 * Volumes of a scripted container engine as directories of this host (test helper, no Docker): the helpers a fork's data
 * goes through run for real over them. A clone helper copies one volume into another, and a SQLite check copies a file out
 * and opens it with the Node of this computer, so what a test reads back is what the production argv made.
 */
import { spawnSync } from 'node:child_process'
import { cpSync, mkdirSync, mkdtempSync, readdirSync, rmSync } from 'node:fs'
import { join, posix } from 'node:path'
import type { TestContext } from 'node:test'
import { EngineArgvExitError } from '../../src/server/runtime/lab/container-engine-runner.ts'
import { flagValues } from './pg-fork-server-engine.ts'

interface HostMount {
  readonly target: string
  readonly dir: string
}

export function hostVolumes(
  t: TestContext,
  /** A disk directory of the test. */
  base: string,
  /** Live volumes, by name, where they already are. */
  live: Readonly<Record<string, string>>,
) {
  const root = mkdtempSync(join(base, 'volumes-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  /** The mounts of every container that stays, by its name. */
  const readers = new Map<string, readonly HostMount[]>()
  const copied: string[] = []
  const dirOf = (volume: string): string => live[volume] ?? join(root, volume)

  const mountsOf = (argv: readonly string[]): HostMount[] =>
    flagValues(argv, '--mount').map(value => {
      const fields = new Map(value.split(',').map(field => field.split('=') as [string, string]))
      const at = join(dirOf(fields.get('source') ?? ''), fields.get('volume-subpath') ?? '')
      return { target: fields.get('target') ?? '', dir: at }
    })
  /** Where the container that has `mounts` finds `path` on this host. */
  const onHost = (mounts: readonly HostMount[], path: string): string => {
    const mount = mounts.find(({ target }) => path === target || path.startsWith(`${target}/`))
    return mount === undefined ? path : join(mount.dir, posix.relative(mount.target, path))
  }
  const spawned = (command: string, args: readonly string[]): string => {
    const { status, stdout, stderr } = spawnSync(command, args, { encoding: 'utf8' })
    if (status !== 0) throw new EngineArgvExitError(stderr, status, stderr)
    return stdout
  }

  /** The engine's answer to every argv that touches a volume, or `undefined`. */
  function answer(argv: readonly string[]): string | undefined {
    const [verb, sub] = argv
    const last = argv.at(-1) ?? ''
    if (verb === 'volume' && sub === 'create') {
      mkdirSync(dirOf(last))
      return undefined
    }
    if (verb === 'volume' && sub === 'rm') {
      if (live[last] !== undefined) throw new Error(`the live volume ${last} was removed`)
      rmSync(dirOf(last), { recursive: true, force: true })
      return undefined
    }
    const name = flagValues(argv, '--name')[0] ?? ''
    const mounts = mountsOf(argv)
    if (verb === 'run' && name.startsWith('kovo-lab-volclone-')) {
      const [from, to] = argv.slice(-2) as [string, string]
      copied.push(flagValues(argv, '--mount')[0]?.split(',')[1]?.slice('source='.length) ?? '')
      cpSync(onHost(mounts, from), onHost(mounts, to), { recursive: true })
      return ''
    }
    if (verb === 'run' && name.startsWith('kovo-lab-sqlread-')) {
      readers.set(name, mounts)
      return ''
    }
    if (verb === 'run' && name.startsWith('kovo-lab-sqlcopy-')) {
      const at = argv.indexOf('-c')
      const paths = argv.slice(-2).map(path => onHost(mounts, path))
      return spawned('sh', [...argv.slice(at, -2), ...paths])
    }
    const reader = verb === 'exec' ? argv.findIndex(word => readers.has(word)) : -1
    if (reader < 0) return undefined
    const [command = '', ...args] = argv.slice(reader + 1)
    const file = onHost(readers.get(argv[reader] ?? '') ?? [], last)
    return spawned(command === 'node' ? process.execPath : command, [...args.slice(0, -1), file])
  }
  return {
    answer,
    /** The source volume of every copy, in order. */
    copied,
    /** Where a container launched with `argv` has `path`. */
    pathIn: (argv: readonly string[], path: string): string => onHost(mountsOf(argv), path),
    /** Every volume that is still there but the live ones. */
    left: (): string[] => readdirSync(root),
  }
}
