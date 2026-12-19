/** Opt-in via --import in a read-only fast-test batch. The preload is local to that Node process. */
import { realpathSync } from 'node:fs'
import { resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript-v6'
import {
  diskStamp,
  enableRepoTreeSnapshot,
  isSnapshotPath,
  readRepoTreeSnapshot,
} from './fast-test-repo-snapshot.mts'
import {
  createPerTreeProgramCache,
  gitBlobOid,
  STATIC_PROGRAM_CACHE_MAX_BYTES,
} from './static-program-cache.mts'
import { inferScriptKind, installSharedTypescript } from './static-typescript-hook.mts'

export { readRepoTreeSnapshot } from './fast-test-repo-snapshot.mts'

const root = realpathSync.native(fileURLToPath(new URL('../..', import.meta.url)))
enableRepoTreeSnapshot(root)
const snapshot = readRepoTreeSnapshot(root)
const tree = { root, treeOid: 'fast-test:syntax', checkerTreeOid: 'fast-test:syntax' }
const programs = createPerTreeProgramCache({
  // Every entry lives in this process, with one loaded compiler and one worktree.
  lockfileSha: 'fast-test-worker',
  maxBytes: STATIC_PROGRAM_CACHE_MAX_BYTES,
  onEvict: ({ treeOid, freedBytes }) =>
    process.stderr.write(`fast-test: evicted ${treeOid} (~${freedBytes} bytes)\n`),
})

export const sharedProgramCacheStats = () => programs.stats()

/**
 * Record the stock host's I/O surface, including missing paths used for module resolution. Validate dependencies
 * outside src/scripts too, without serving their reads from the repo snapshot. Custom hosts stay with TypeScript.
 */
function observedCompilerHost(options: ts.CompilerOptions) {
  const host = ts.createCompilerHost(options)
  const files = new Map<string, string | undefined>()
  const lookups: Array<() => boolean> = []
  let reusable = true
  const valid = () =>
    reusable &&
    [...files].every(([path, stamp]) => diskStamp(path) === stamp) &&
    lookups.every(validate => validate())
  const read = host.readFile
  host.readFile = path => {
    try {
      const stamp = diskStamp(path)
      if (files.has(path) && files.get(path) !== stamp) reusable = false
      files.set(path, stamp)
    } catch {
      reusable = false // TypeScript's own host handles its read errors.
    }
    return read(path)
  }
  // TS caches resolution lookups within one build. Recheck the same stock-host answers on reuse.
  function observe<T>(fn: (path: string) => T, signature: (value: T) => string) {
    return (path: string): T => {
      const result = fn(path)
      const expected = signature(result)
      lookups.push(() => signature(fn(path)) === expected)
      return result
    }
  }
  host.fileExists = observe(host.fileExists, String)
  if (host.directoryExists) host.directoryExists = observe(host.directoryExists, String)
  if (host.getDirectories) host.getDirectories = observe(host.getDirectories, JSON.stringify)
  if (host.realpath) host.realpath = observe(host.realpath, String)
  if (host.getEnvironmentVariable)
    host.getEnvironmentVariable = observe(host.getEnvironmentVariable, String)
  if (host.readDirectory) {
    const readDirectory = host.readDirectory
    host.readDirectory = (...args) => {
      reusable = false // A glob's recursive inputs are not covered by the individual resolution probes.
      return readDirectory(...args)
    }
  }
  return {
    host,
    valid: () => {
      try {
        return valid()
      } catch {
        return false
      }
    },
  }
}

function inputKey(names: readonly string[], options: ts.CompilerOptions): string | undefined {
  const valid = (value: unknown): boolean => {
    if (value === null || typeof value === 'string' || typeof value === 'boolean') return true
    if (typeof value === 'number') return Number.isFinite(value)
    if (Array.isArray(value)) return value.every(valid)
    return (
      typeof value === 'object' &&
      value !== null &&
      Object.getPrototypeOf(value) === Object.prototype &&
      Object.values(value).every(valid)
    )
  }
  try {
    if (valid(options)) return JSON.stringify([names, options])
  } catch (error) {
    if (!(error instanceof RangeError)) throw error
    // Cyclic options belong to the original compiler call.
  }
  return undefined
}

function realWorktreePath(path: string): boolean {
  if (!isSnapshotPath(root, path)) return false
  try {
    return realpathSync.native(path) === path
  } catch (error) {
    if (!(error instanceof Error) || !('code' in error)) throw error
    return false // Missing or inaccessible roots keep TypeScript's own diagnostic path.
  }
}

const dependencies = new WeakMap<ts.Program, () => boolean>()

const createProgram: typeof ts.createProgram = (
  ...args:
    | [ts.CreateProgramOptions]
    | [
        readonly string[],
        ts.CompilerOptions,
        ts.CompilerHost?,
        ts.Program?,
        (readonly ts.Diagnostic[])?,
      ]
) => {
  const first = args[0]
  const request = 'rootNames' in first ? first : { rootNames: first, options: args[1]! }
  const native = () =>
    'rootNames' in first
      ? ts.createProgram(first)
      : ts.createProgram(first, args[1]!, args[2], args[3], args[4])

  // Keep the original host, program, diagnostics and project reference semantics on advanced call shapes.
  if (
    process.cwd() !== root ||
    ('rootNames' in first
      ? Object.keys(first).some(key => key !== 'rootNames' && key !== 'options')
      : args.slice(2).some(value => value !== undefined))
  )
    return native()

  const { rootNames, options } = request
  if (rootNames.length === 0 || rootNames.some(name => !realWorktreePath(resolve(root, name))))
    return native()

  // Restrict the opt-in to data-only compiler options. Config ASTs and other non-plain inputs keep native behavior.
  if (options.configFile || options.traceResolution) return native()
  const key = inputKey(rootNames, options)
  if (key === undefined) return native()
  return programs.program({ ...tree, treeOid: gitBlobOid(key) }, rootNames, options, {
    reuse: program =>
      inputKey(program.getRootFileNames(), program.getCompilerOptions()) === key &&
      dependencies.get(program)?.() === true,
    build() {
      const { host, valid } = observedCompilerHost(options)
      const program = ts.createProgram({ rootNames, options, host })
      if (valid()) dependencies.set(program, valid)
      return program
    },
  })
}

const createSourceFile: typeof ts.createSourceFile = (name, text, target, parents, kind) => {
  const path = resolve(root, name)
  // Callers can pass synthetic text, a fixture label, or custom parse options. Only cache exact worktree reads.
  if (
    process.cwd() === root &&
    typeof target === 'number' &&
    isSnapshotPath(root, path) &&
    (kind === undefined || kind === inferScriptKind(name, undefined))
  ) {
    try {
      if (snapshot.readFile(path) === text && realpathSync.native(path) === path)
        return programs.sourceFile(tree, path, text, target, {
          label: name,
          parents: parents === true,
        })
    } catch (error) {
      if (!(error instanceof Error) || !('code' in error)) throw error
      // An inaccessible or missing file is a synthetic input as far as createSourceFile is concerned.
    }
  }
  return ts.createSourceFile(name, text, target, parents, kind)
}

installSharedTypescript({ createProgram, createSourceFile })
