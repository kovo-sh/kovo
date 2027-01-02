/**
 * What the files of a commit import at run time, read from git alone: the check before queueing asks for a merge commit that
 * no worktree holds. docker-suite-pick.mts asks which files a Docker suite leads to.
 *
 * The parts are those of the fast-test picker: the scanner of imports (test-impact-scan.mts), the folder that says which file
 * an `import(expr)` loads (test-impact-url-barrel.mts), and its reviewed table for what the folder cannot tell. A type-only
 * import is no link: nothing of it is left at run time.
 */
import { spawnSync } from 'node:child_process'
import { posix } from 'node:path'
import { isCodeFile } from './test-impact-code-file.mts'
import { dynamicImportResolution } from './test-impact-opaque.mts'
import { scanSource } from './test-impact-scan.mts'
import { analyzeFile } from './test-impact-url-barrel.mts'
import { SpecifierFolder } from './test-impact-url-fold.mts'

export function git(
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
export function readBlobs(repo: string, names: readonly string[]): ReadonlyMap<string, string> {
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

/** No path literal: only imports are asked for. */
const NO_PATHS = /(?!)/

interface FileImports {
  readonly files: readonly string[]
  /** Loads a file that the code does not tell: it may be any. */
  readonly unknown: boolean
}

/** The folder over the files of one commit. */
class CommitFolder extends SpecifierFolder {
  private readonly repo: string
  private readonly rev: string
  private readonly kindByPath = new Map<string, 'file' | 'dir'>()
  private readonly texts = new Map<string, string>()

  constructor(repo: string, rev: string) {
    super(repo)
    this.repo = repo
    this.rev = rev
    const listed = git(repo, ['ls-tree', '-r', '-z', '--name-only', rev], [0]).toString('utf8')
    for (const file of listed.split('\0').filter(Boolean)) {
      this.kindByPath.set(file, 'file')
      for (let i = file.lastIndexOf('/'); i > 0; i = file.lastIndexOf('/', i - 1)) {
        const dir = file.slice(0, i)
        if (this.kindByPath.has(dir)) break
        this.kindByPath.set(dir, 'dir')
      }
    }
  }

  /** Reads these in one go. */
  load(files: readonly string[]): void {
    const names = files.filter(f => !this.texts.has(f)).map(f => `${this.rev}:${f}`)
    if (names.length === 0) return
    for (const [name, text] of readBlobs(this.repo, names))
      this.texts.set(name.slice(this.rev.length + 1), text)
  }

  codeBelow(dir: string): readonly string[] {
    return [...this.kindByPath].flatMap(([path, kind]) =>
      kind === 'file' && path.startsWith(`${dir}/`) && isCodeFile(path) ? [path] : [],
    )
  }

  override readText(rel: string): string | null {
    if (this.statKind(rel) !== 'file') return null
    this.load([rel])
    return this.texts.get(rel) ?? null
  }

  protected override statKind(rel: string): 'file' | 'dir' | null {
    return this.kindByPath.get(rel) ?? null
  }
}

/** The imports of one commit's files, each file read once. */
export class CommitImports {
  private readonly folder: CommitFolder
  private readonly memo = new Map<string, FileImports>()

  /** `first`: the files that are asked for first, read in one go. */
  constructor(repo: string, rev: string, first: readonly string[]) {
    this.folder = new CommitFolder(repo, rev)
    this.folder.load(first)
  }

  private read(file: string): FileImports {
    const { folder } = this
    const text = isCodeFile(file) ? folder.readText(file) : null
    if (text === null) return { files: [], unknown: false }
    const scan = scanSource(text, false, NO_PATHS)
    const files = new Set<string>()
    let unknown = false
    for (const dep of scan.deps) {
      if (dep.kind !== 'import') continue
      const to = folder.classifyExact(file, dep.spec)
      if (to.kind === 'module') files.add(to.target)
      else if (to.kind === 'opaque') files.add(posix.join(posix.dirname(file), dep.spec)) // not in this commit
    }
    if (scan.unknownCalls.length + scan.dirPrefixes.length > 0) {
      const known = dynamicImportResolution(file)
      if (known?.kind === 'scope')
        for (const f of known.dirs.flatMap(dir => folder.codeBelow(dir)))
          if (known.files.test(f)) files.add(f)
      if (known === undefined)
        for (const to of analyzeFile(folder, file).dynamicSites.flatMap(s => s.resolutions))
          if (to.kind === 'module') files.add(to.target)
          else if (to.kind === 'scope') for (const f of folder.codeBelow(to.dir)) files.add(f)
          else if (to.kind !== 'external') unknown = true
    }
    return { files: [...files], unknown }
  }

  of(file: string): FileImports {
    let found = this.memo.get(file)
    if (!found) this.memo.set(file, (found = this.read(file)))
    return found
  }

  /** Every file that `from` leads to, itself included, at any distance. `unknown`: one of them may load any file. */
  reach(from: string): { readonly files: ReadonlySet<string>; readonly unknown: boolean } {
    const files = new Set([from])
    let unknown = false
    for (let layer = [from]; layer.length > 0;) {
      this.folder.load(layer.filter(isCodeFile))
      const found = layer.map(f => this.of(f))
      unknown ||= found.some(f => f.unknown)
      layer = [...new Set(found.flatMap(f => f.files))].filter(f => !files.has(f))
      for (const f of layer) files.add(f)
    }
    return { files, unknown }
  }
}
