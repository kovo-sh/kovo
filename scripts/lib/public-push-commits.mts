/**
 * The one reader of what a range of commits makes public: of EVERY commit its message, its new lines and the paths it
 * adds (public-push-guard.mts, check-provider-secrets.mts, check-no-oss-vuln-leaks.mts). A line added in one commit and
 * deleted in the next is pushed with the first one, so the final diff of a branch never answers this.
 *
 * It reads the objects themselves, never git's text of a diff: no attribute, binary rule, encoding or setting decides
 * what is seen. A line is new when no parent's version of the file has it, in an ordinary commit and in a merge alike.
 * Replace refs are ignored: git pushes the real objects.
 */
import { spawnSync } from 'node:child_process'

export interface AddedFile {
  readonly path: string
  /** No parent has this path (a renamed file is a new path with all its lines). */
  readonly created: boolean
  /** The commit's whole version of the file; empty for a submodule. */
  readonly content: Buffer
  /** The new lines, joined by a line feed. */
  readonly added: Buffer
  /** Line number in `content`, per new line. */
  readonly lines: readonly number[]
}
export interface PublicCommit {
  readonly sha: string
  /** Its message as UTF-8 and, where it names another encoding, as git reads it in that one: the bytes are public either way. */
  readonly messages: readonly string[]
  readonly files: readonly AddedFile[]
}

const LF = 10
const MAX_CHILD_OUTPUT = Number.POSITIVE_INFINITY

/** stdout of one git command; throws on any failure, naming the command but never its output. */
function gitBytes(repo: string, args: readonly string[], input?: string): Buffer {
  const r = spawnSync('git', ['-C', repo, '--no-replace-objects', ...args], {
    maxBuffer: MAX_CHILD_OUTPUT,
    stdio: ['pipe', 'pipe', 'pipe'],
    input: input ?? '',
  })
  if (r.error || r.status !== 0) {
    const why = (r.error as NodeJS.ErrnoException | undefined)?.code ?? `exit ${r.status}`
    throw new Error(`git ${args[0]} failed (${why})`)
  }
  return r.stdout
}

/** Trimmed stdout of a git command that answers by its exit code; null: it says no. */
export function gitOutput(repo: string, args: readonly string[]): string | null {
  const r = spawnSync('git', ['-C', repo, ...args], { encoding: 'utf8' })
  return r.status === 0 ? r.stdout.trim() : null
}

/** The commits `head` reaches and none of `known` does, oldest first. */
export function commitsBeyond(repo: string, known: readonly string[], head: string): string[] {
  const range = [...known.map(commit => `^${commit}`), head]
  const args = ['rev-list', '--reverse', '--end-of-options', ...range, '--']
  return gitBytes(repo, args).toString('latin1').split('\n').filter(Boolean)
}

/** A file holding a NUL byte is no text: its bytes spell words by accident, so only keys are looked for in it. */
export const isBinary = (content: Uint8Array): boolean => content.includes(0)

/** Each of these objects with its content, in order. */
function* readObjects(
  repo: string,
  type: 'blob' | 'commit',
  oids: readonly string[],
): Generator<readonly [string, Buffer]> {
  const out = gitBytes(repo, ['cat-file', '--batch', '--buffer'], `${oids.join('\n')}\n`)
  let from = 0
  for (const oid of oids) {
    const lf = out.indexOf(LF, from)
    const [name, kind, size] = out.toString('latin1', from, lf).split(' ')
    if (name !== oid || kind !== type) throw new Error('unreadable git object')
    const end = lf + 1 + Number(size)
    yield [oid, out.subarray(lf + 1, end)]
    from = end + 1
  }
}

interface ChangedFile {
  readonly path: string
  /** Its blob in the commit; null: a submodule. */
  readonly blob: string | null
  /** Its blob in each parent that has the path; null: a submodule there. */
  readonly before: readonly (string | null)[]
}

/** Commit -> the files whose version differs from that of every parent; a deleted one is none. */
function changedFiles(repo: string, commits: readonly string[]): Map<string, ChangedFile[]> {
  const args = ['diff-tree', '--stdin', '-r', '-c', '--root', '--raw', '-z', '--no-renames']
  const fields = gitBytes(repo, args, `${commits.join('\n')}\n`)
    .toString()
    .split('\0')
  const byCommit = new Map<string, ChangedFile[]>()
  let files: ChangedFile[] = []
  for (let i = 0; i < fields.length - 1; i++) {
    const field = fields[i]!
    const parents = /^:*/.exec(field)![0].length
    if (parents === 0) {
      files = []
      byCommit.set(field, files)
      continue
    }
    // `:<mode per parent> <mode> <oid per parent> <oid> <status>`, then the path.
    const row = field.slice(parents).split(' ')
    const versions = row.slice(0, parents + 1).map((mode, n) => {
      const oid = row[parents + 1 + n]!
      return { absent: /^0+$/.test(mode), blob: mode === '160000' ? null : oid }
    })
    const path = fields[++i]!
    const now = versions.pop()!
    if (now.absent) continue
    files.push({ path, blob: now.blob, before: versions.filter(v => !v.absent).map(v => v.blob) })
  }
  return byCommit
}

/** Every line of `content` (the end of the last one starts no other) with its first and last byte offset. */
function* linesIn(content: Buffer): Generator<readonly [number, number]> {
  for (let from = 0; from < content.length;) {
    const lf = content.indexOf(LF, from)
    const end = lf < 0 ? content.length : lf
    yield [from, end]
    from = end + 1
  }
}

/** The lines of `content` that none of `parents` has. */
function newLines(content: Buffer, parents: readonly Buffer[]): Pick<AddedFile, 'added' | 'lines'> {
  const known = new Set<string>()
  for (const p of parents)
    for (const [from, end] of linesIn(p)) known.add(p.toString('latin1', from, end))
  const rows: Buffer[] = []
  const lines: number[] = []
  let line = 0
  for (const [from, end] of linesIn(content)) {
    line++
    if (known.size > 0 && known.has(content.toString('latin1', from, end))) continue
    // With its own line feed, where it has one.
    rows.push(content.subarray(from, end + 1))
    lines.push(line)
  }
  return { added: lines.length === line ? content : Buffer.concat(rows), lines }
}

/** The message of a commit object (what follows its first empty line), in every reading of `PublicCommit.messages`. */
function messagesOf(repo: string, sha: string, commit: Buffer): string[] {
  const at = commit.indexOf('\n\n')
  if (at < 0) return []
  const asUtf8 = commit.toString('utf8', at + 2)
  if (!/^encoding /m.test(commit.toString('latin1', 0, at))) return [asUtf8]
  const read = ['rev-list', '--no-walk', '--no-commit-header', '--encoding=UTF-8', '--format=%B']
  return [asUtf8, gitBytes(repo, [...read, sha]).toString()]
}

/** Objects are read for this many commits at once, so a long history is never held in memory whole. */
const COMMITS_PER_READ = 50
/** Blobs of a tree asked from git at once. */
const BLOBS_PER_READ = 2000

/** Every commit `head` reaches and none of `known` does, oldest first. Throws when git cannot read one. */
export function* publicCommits(
  repo: string,
  known: readonly string[],
  head: string,
): Generator<PublicCommit> {
  const all = commitsBeyond(repo, known, head)
  for (let i = 0; i < all.length; i += COMMITS_PER_READ) {
    const shas = all.slice(i, i + COMMITS_PER_READ)
    const messages = new Map<string, string[]>()
    for (const [sha, commit] of readObjects(repo, 'commit', shas))
      messages.set(sha, messagesOf(repo, sha, commit))
    const changed = changedFiles(repo, shas)
    const wanted = [...changed.values()].flat().flatMap(f => [f.blob, ...f.before])
    const blobs = new Map(
      readObjects(repo, 'blob', [...new Set(wanted.filter(oid => oid !== null))]),
    )
    const textOf = (oid: string | null) => (oid === null ? Buffer.alloc(0) : blobs.get(oid)!)
    for (const sha of shas) {
      const files = (changed.get(sha) ?? []).map(({ path, blob, before }) => {
        const content = textOf(blob)
        return {
          ...{ path, created: before.length === 0, content },
          ...newLines(content, before.map(textOf)),
        }
      })
      yield { sha, messages: messages.get(sha)!, files }
    }
  }
}

/**
 * Hands the paths of the tree of `commit` to `onPaths`, then each of its distinct file contents to `onBlob`, until that
 * returns false.
 */
export function readTree(
  repo: string,
  commit: string,
  onPaths: (paths: readonly string[]) => void,
  onBlob: (content: Buffer) => boolean,
): void {
  const entries = gitBytes(repo, ['ls-tree', '-r', '-z', commit]).toString().split('\0')
  const files = entries.filter(Boolean).map(e => {
    const tab = e.indexOf('\t')
    const [, type, oid] = e.slice(0, tab).split(' ')
    return { type, oid: oid!, path: e.slice(tab + 1) }
  })
  onPaths(files.map(f => f.path))
  const oids = [...new Set(files.filter(f => f.type === 'blob').map(f => f.oid))]
  for (let i = 0; i < oids.length; i += BLOBS_PER_READ)
    for (const [, content] of readObjects(repo, 'blob', oids.slice(i, i + BLOBS_PER_READ)))
      if (!onBlob(content)) return
}
