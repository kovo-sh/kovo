/**
 * What scripts/stale-script-sweep.mts needs a parser for, read once for every swept repo (stale-sweep-syntax-op.mts
 * `fileSyntax`): in this process, or on one pool node when this host has no packages (pool-op.mts).
 *
 * The pool node gets the needed files as one commit, `r<n>/<path>` per swept repo, built in a throwaway repository that
 * borrows the objects of the swept ones: nothing is written into any of them.
 */
import { createRequire } from 'node:module'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { basename, dirname, join } from 'node:path'
import { hostParked } from './host-parked.mts'
import { resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { KERNEL_REVIEW_CHILD_TIMEOUT_MS } from './merge-train-kernel-review.mts'
import { type PoolOpPorts, poolOpPorts, runPoolOp } from './pool-op.mts'
import {
  FILE_TOKEN,
  fileKind,
  isCandidate,
  JS_FILE,
  LOADER_SEED,
  type LoadPattern,
  type RepoSnapshot,
} from './stale-sweep-callers.mts'
import { git, gitText, SWEEP_REF, type SweptRepo } from './stale-sweep-sources.mts'

/** The repository these scripts run from. */
const CODE_ROOT = dirname(dirname(import.meta.dirname))
const COMMITTER = ['-c', 'user.name=stale-script-sweep', '-c', 'user.email=stale-sweep@localhost']

export interface FileSyntax {
  readonly loads: readonly LoadPattern[]
  /** Of a test: the words of its string literals that can name a file. */
  readonly words: readonly string[]
  /** Of a swept script: the line its beacon import goes to; null = no safe place. */
  readonly beaconLine: number | null
}
export interface SyntaxQuestion {
  /** File names without a dot at the root of a swept repo. */
  readonly bare: readonly string[]
}
/** The syntax of one JS/TS file of a swept repo. */
export type SyntaxOf = (repo: RepoSnapshot, path: string) => FileSyntax

const NOTHING: FileSyntax = { loads: [], words: [], beaconLine: null }

/** The JS/TS files whose syntax some rule reads: loaders, swept scripts, and tests naming a swept script. */
function neededFiles(repos: readonly SweptRepo[]): string[][] {
  const names = new Set(
    repos.flatMap(r => [...r.files.keys()].filter(isCandidate).map(p => basename(p))),
  )
  return repos.map(repo =>
    [...repo.files]
      .filter(([path, text]) => {
        if (!JS_FILE.test(path)) return false
        const kind = fileKind(path, text)
        if (kind === 'test') return (text.match(FILE_TOKEN) ?? []).some(name => names.has(name))
        return kind === 'code' && (isCandidate(path) || LOADER_SEED.test(text))
      })
      .map(([path]) => path),
  )
}

/** A throwaway repository whose `commit` (on top of `main`) holds the `needed` files; it reads the swept repos' objects. */
function snapshot(repos: readonly SweptRepo[], needed: readonly string[][], dir: string): string {
  const objects = [CODE_ROOT, ...repos.map(r => r.root)].map(root =>
    gitText(root, ['rev-parse', '--path-format=absolute', '--git-path', 'objects']),
  )
  git(dir, ['init', '-q', '-b', 'sweep'])
  writeFileSync(join(dir, '.git/objects/info/alternates'), `${[...new Set(objects)].join('\n')}\n`)
  const main = gitText(CODE_ROOT, ['rev-parse', '--verify', `${SWEEP_REF}^{commit}`])
  git(dir, ['update-ref', SWEEP_REF, main])
  const info = needed.flatMap((paths, n) =>
    paths.map(path => `100644 ${repos[n]!.blobs.get(path)}\tr${n}/${path}\0`),
  )
  git(dir, ['update-index', '-z', '--index-info'], info.join(''))
  const tree = gitText(dir, ['write-tree'])
  return gitText(dir, [...COMMITTER, 'commit-tree', tree, '-p', main, '-m', 'swept files'])
}

function decodeSyntax(v: unknown, asked: readonly string[]): Record<string, FileSyntax> | null {
  const files = (v ?? {}) as Record<string, Partial<Record<keyof FileSyntax, unknown>> | undefined>
  const whole = asked.every(key => {
    const f = files[key]
    return (
      Array.isArray(f?.loads) &&
      f.loads.every(l => /^(?:list|run)$/.test(l?.via) && typeof l.pattern === 'string') &&
      Array.isArray(f.words) &&
      f.words.every(w => typeof w === 'string') &&
      (f.beaconLine === null || Number.isSafeInteger(f.beaconLine))
    )
  })
  return whole ? (files as Record<string, FileSyntax>) : null
}

/** The syntax of every needed file; throws when no pool node answered, so the sweep never plans on a guess. */
export function readSyntax(
  repos: readonly SweptRepo[],
  ports: PoolOpPorts = poolOpPorts(),
): SyntaxOf {
  const needed = neededFiles(repos)
  const texts = new Map(
    needed.flatMap((paths, n) => paths.map(p => [`r${n}/${p}`, repos[n]!.files.get(p)!] as const)),
  )
  const bare = [
    ...new Set(repos.flatMap(r => [...r.files.keys()].filter(path => !/[./]/.test(path)))),
  ]
  const question: SyntaxQuestion = { bare }
  const dir =
    hostParked(ports.env).kind === 'open'
      ? null
      : mkdtempSync(join(resolveKovoTmpDir(ports.env), 'kovo-stale-sweep-'))
  try {
    const answer = runPoolOp<Record<string, FileSyntax>>(
      {
        label: 'stale-sweep-syntax',
        script: 'scripts/lib/stale-sweep-syntax-op.mts',
        input: question,
        repo: dir ?? CODE_ROOT,
        tree: dir === null ? 'none' : { commit: snapshot(repos, needed, dir) },
        refs: [],
        waitForCapacity: true,
        timeoutMs: KERNEL_REVIEW_CHILD_TIMEOUT_MS, // every loader and test of every swept repo is parsed
        here: () => {
          const op = createRequire(import.meta.url)(
            './stale-sweep-syntax-op.mts',
          ) as typeof import('./stale-sweep-syntax-op.mts')
          return Object.fromEntries(
            [...texts].map(([key, text]) => [key, op.fileSyntax(key, text, question)]),
          )
        },
        decode: v => decodeSyntax(v, [...texts.keys()]),
      },
      ports,
    )
    if (answer.kind === 'no_verdict')
      throw new Error(`no verdict (infrastructure), nothing swept: ${answer.reason}`)
    const at = new Map<RepoSnapshot, number>(repos.map((r, n) => [r, n]))
    return (repo, path) => answer.value[`r${at.get(repo)}/${path}`] ?? NOTHING
  } finally {
    if (dir !== null) rmSync(dir, { recursive: true, force: true })
  }
}
