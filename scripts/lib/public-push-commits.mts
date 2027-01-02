/**
 * The one reader of what a range of commits makes public: of EVERY commit its message, its added lines and the paths it
 * adds (public-push-guard.mts, check-provider-secrets.mts, check-no-oss-vuln-leaks.mts). A line added in one commit and
 * deleted in the next is pushed with the first one, so the final diff of a branch never answers this.
 *
 * A merge commit counts with its own lines only (`-c`: lines no parent has). Every file is read as text, whatever
 * `.gitattributes` or the user's git configuration say, and replace refs are ignored: git pushes the real objects.
 */
import { spawnSync } from 'node:child_process'

export interface AddedFile {
  readonly path: string
  /** The commit creates this path (a renamed file is a new path with all its lines). */
  readonly created: boolean
  /** The added lines, joined by a line feed. */
  readonly added: Buffer
  /** Line number in the commit's version of the file, per added line. */
  readonly lines: readonly number[]
}
export interface PublicCommit {
  readonly sha: string
  readonly message: string
  readonly files: readonly AddedFile[]
}

const [LF, NUL, AT, PLUS, MINUS, QUOTE] = [10, 0, 64, 43, 45, 34]
const MAX_CHILD_OUTPUT = Number.POSITIVE_INFINITY

/** stdout of one git command; throws on any failure, naming the command but never its output. */
export function gitBytes(repo: string, args: readonly string[], input?: string): Buffer {
  const r = spawnSync('git', ['-C', repo, '--no-replace-objects', ...args], {
    maxBuffer: MAX_CHILD_OUTPUT,
    stdio: ['pipe', 'pipe', 'pipe'],
    input: input ?? '',
  })
  if (r.error || r.status !== 0) {
    const why = (r.error as NodeJS.ErrnoException | undefined)?.code ?? `exit ${r.status}`
    throw new Error(`git ${args.find(a => !a.startsWith('-') && !a.includes('='))} failed (${why})`)
  }
  return r.stdout
}

/** Trimmed stdout of a git command that answers by its exit code; null: it says no. */
export function gitOutput(repo: string, args: readonly string[]): string | null {
  const r = spawnSync('git', ['-C', repo, ...args], { encoding: 'utf8' })
  return r.status === 0 ? r.stdout.trim() : null
}

const ESCAPES: Readonly<Record<string, number>> = {
  ...{ a: 7, b: 8, t: 9, n: 10, v: 11, f: 12, r: 13 },
  ...{ '"': 34, '\\': 92 },
}

/** A path as git prints it in a patch header: plain, or C-quoted when it holds a control character, quote or backslash. */
function unquotePath(raw: Buffer): string {
  if (raw[0] !== QUOTE) return raw.toString()
  const out: number[] = []
  for (let i = 1; i < raw.length - 1; i++) {
    if (raw[i] !== 92) {
      out.push(raw[i]!)
      continue
    }
    const octal = raw.toString('latin1', i + 1, i + 4)
    if (/^[0-7]{3}$/.test(octal)) {
      out.push(Number.parseInt(octal, 8))
      i += 3
    } else out.push(ESCAPES[String.fromCharCode(raw[++i]!)] ?? raw[i]!)
  }
  return Buffer.from(out).toString()
}

/** Path of a `diff --git a/P b/P` (without renames both halves name P) or `diff --combined P` header line. */
function headerPath(row: Buffer): string {
  const text = row.toString('latin1')
  const combined = ['diff --combined ', 'diff --cc '].find(h => text.startsWith(h))
  if (combined) return unquotePath(row.subarray(combined.length))
  const both = row.subarray('diff --git '.length)
  const path = unquotePath(both.subarray((both.length + 1) / 2))
  if (!text.startsWith('diff --git ') || !path.startsWith('b/'))
    throw new Error('unreadable patch header')
  return path.slice(2)
}

interface OpenFile {
  path: string
  created: boolean
  rows: Buffer[]
  lines: number[]
}

/** Parses `git log -p` output whose records start with a NUL byte, which no patch line does. */
function parseCommits(log: Buffer): PublicCommit[] {
  const commits: { sha: string; message: string; files: AddedFile[] }[] = []
  let file: OpenFile | null = null
  /** Parents of the open hunk (columns before a line's text); 0: outside a hunk. */
  let columns = 0
  let line = 0
  const close = () => {
    if (!file) return
    const { path, created, rows, lines } = file
    const added = Buffer.concat(rows.flatMap((r, i) => (i ? [Buffer.from('\n'), r] : [r])))
    commits.at(-1)!.files.push({ path, created, added, lines })
    file = null
  }
  for (let from = 0; from < log.length; ) {
    if (log[from] === NUL) {
      close()
      const shaEnd = log.indexOf(NUL, from + 1)
      const end = log.indexOf(NUL, shaEnd + 1)
      if (shaEnd < 0 || end < 0) throw new Error('unreadable git log record')
      const sha = log.toString('latin1', from + 1, shaEnd)
      if (!/^[0-9a-f]{40,64}$/.test(sha)) throw new Error('unreadable git log record')
      commits.push({ sha, message: log.toString('utf8', shaEnd + 1, end), files: [] })
      columns = 0
      from = end + 1
      continue
    }
    const lf = log.indexOf(LF, from)
    const row = log.subarray(from, lf < 0 ? log.length : lf)
    from += row.length + 1
    if (row[0] === 100 && row.toString('latin1', 0, 5) === 'diff ') {
      close()
      file = { path: headerPath(row), created: false, rows: [], lines: [] }
      columns = 0
    } else if (row[0] === AT && file) {
      const at = row.indexOf(' ')
      const plus = row.indexOf(' +')
      columns = at - 1
      line = Number.parseInt(row.toString('latin1', plus + 2), 10)
      if (!(columns > 0) || plus < 0 || !Number.isInteger(line))
        throw new Error('unreadable patch hunk')
    } else if (columns === 0) {
      if (file && row.toString('latin1', 0, 14) === 'new file mode ') file.created = true
    } else if (file) {
      const marks = row.subarray(0, columns)
      // The blank row before the next record, `\ No newline at end of file`, a removed line.
      if (row.length < columns || row[0] === 92 || marks.includes(MINUS)) continue
      if (marks.every(c => c === PLUS)) {
        file.rows.push(row.subarray(columns))
        file.lines.push(line)
      }
      line++
    }
  }
  close()
  return commits
}

const LOG = [
  ...['-c', 'core.quotePath=false', '-c', 'log.showRoot=true', '-c', 'log.showSignature=false'],
  ...['log', '--reverse', '--format=%x00%H%x00%B%x00', '--encoding=UTF-8', '--no-notes'],
  ...['-p', '-c', '-U0', '--inter-hunk-context=0', '--text', '--no-textconv', '--no-ext-diff'],
  ...['--no-renames', '--no-color', '--no-indent-heuristic', '--submodule=short'],
  ...['--src-prefix=a/', '--dst-prefix=b/', '--ignore-submodules=none', '-O/dev/null'],
]

/** Every commit of `base..head`, oldest first; `base` null: every commit `head` reaches. Throws when git cannot read it. */
export function publicCommits(repo: string, base: string | null, head: string): PublicCommit[] {
  const range = base === null ? [head] : [`^${base}`, head]
  return parseCommits(gitBytes(repo, [...LOG, '--end-of-options', ...range, '--']))
}

/** Blobs asked from git at once, so a large tree is never held in memory whole. */
const BLOBS_PER_READ = 2000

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
  for (let i = 0; i < oids.length; i += BLOBS_PER_READ) {
    const asked = oids.slice(i, i + BLOBS_PER_READ)
    const out = gitBytes(repo, ['cat-file', '--batch', '--buffer'], `${asked.join('\n')}\n`)
    let from = 0
    for (const oid of asked) {
      const lf = out.indexOf(LF, from)
      const [name, type, size] = out.toString('latin1', from, lf).split(' ')
      if (name !== oid || type !== 'blob') throw new Error('unreadable git object')
      const end = lf + 1 + Number(size)
      if (!onBlob(out.subarray(lf + 1, end))) return
      from = end + 1
    }
  }
}
