/**
 * Sign-off hygiene digest (`pending-signoffs.mts digest --base <sha> [--head <sha>] [--json]`): the ground-truth git
 * facts a read-only sign-off audit receives inline instead of re-deriving them with its own greps.
 *
 *   - `verdictUntouched`: neither verdict module (`VERDICT_FILES`) changed in `base..head`;
 *   - `kernelFilesTouched`: changed paths under `src/server/kernel/`;
 *   - `baselineFiles`: changed `scripts/*-baseline.json` ratchets;
 *   - `ossScan`: the exit verdict of the ONE public-hygiene checker (`scripts/check-no-oss-vuln-leaks.mts`, spawned
 *     as-is: its salted target list and regexes are never duplicated here). It scans the checked-out working tree, so
 *     a `--head` that is not the checkout is reported `skipped`, never a borrowed pass;
 *   - `files`: every changed path with its line count at `head` (null: deleted), and `largeFiles` (> LARGE_FILE_LINES).
 *
 * `signoffAuditDigest` / `signoffAuditMarkdown` are pure; `collectSignoffAuditDigest` gathers the facts (one
 * `git diff`, one `git cat-file --batch`, one checker spawn). A failed git read throws (the CLI exits 1).
 */
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { catFileBlobs } from './kernel-post-review-scan.ts'
import { gateGitRead } from './gate-git.mts'

/** Both verdict modules a sign-off audit must see untouched (the brief's kernel path and its tracked successor). */
export const VERDICT_FILES = [
  'src/server/kernel/verdict.ts',
  'src/server/verify/policy-corroboration/verdict.ts',
] as const
const KERNEL_DIR = 'src/server/kernel/'
/** Report threshold (not a cap): a changed file longer than this is listed in `largeFiles` for the auditor. */
export const LARGE_FILE_LINES = 700
const OSS_CHECKER = fileURLToPath(new URL('../check-no-oss-vuln-leaks.mts', import.meta.url))

export type ChangedFile =
  | { readonly path: string; readonly status: 'deleted'; readonly lines: null }
  | { readonly path: string; readonly status: 'changed'; readonly lines: number }

export type OssScanStatus =
  | { readonly kind: 'pass' }
  | { readonly kind: 'fail'; readonly detail: string }
  | { readonly kind: 'error'; readonly exit: number | null; readonly detail: string }
  | { readonly kind: 'skipped'; readonly reason: string }

export interface SignoffAuditDigest {
  readonly base: string
  readonly head: string
  readonly verdictUntouched: boolean
  readonly verdictFilesTouched: readonly string[]
  readonly kernelFilesTouched: number
  readonly baselineFiles: readonly string[]
  readonly ossScan: OssScanStatus
  readonly files: readonly ChangedFile[]
  readonly largeFiles: readonly { readonly path: string; readonly lines: number }[]
}

const isBaseline = (p: string): boolean =>
  p.startsWith('scripts/') &&
  !p.slice('scripts/'.length).includes('/') &&
  p.endsWith('-baseline.json')

/** Line count of a text blob (a final line without its newline still counts). */
export function countLines(text: string): number {
  if (text === '') return 0
  let n = 0
  for (let i = text.indexOf('\n'); i !== -1; i = text.indexOf('\n', i + 1)) n++
  return text.endsWith('\n') ? n : n + 1
}

/** The digest of one changed-file snapshot. Pure. */
export function signoffAuditDigest(i: {
  readonly base: string
  readonly head: string
  readonly files: readonly ChangedFile[]
  readonly ossScan: OssScanStatus
}): SignoffAuditDigest {
  const files = [...i.files].sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0))
  const paths = files.map(f => f.path)
  const verdictFilesTouched = VERDICT_FILES.filter(v => paths.includes(v))
  return {
    base: i.base,
    head: i.head,
    verdictUntouched: verdictFilesTouched.length === 0,
    verdictFilesTouched,
    kernelFilesTouched: paths.filter(p => p.startsWith(KERNEL_DIR)).length,
    baselineFiles: paths.filter(isBaseline),
    ossScan: i.ossScan,
    files,
    largeFiles: files.flatMap(f =>
      f.lines !== null && f.lines > LARGE_FILE_LINES ? [{ path: f.path, lines: f.lines }] : [],
    ),
  }
}

const ossLine = (s: OssScanStatus): string => {
  switch (s.kind) {
    case 'pass':
      return 'PASS'
    case 'fail':
      return `FAIL (${s.detail})`
    case 'error':
      return `ERROR exit=${s.exit ?? 'signal'} (${s.detail})`
    case 'skipped':
      return `SKIPPED (${s.reason})`
    default:
      return assertNever(s)
  }
}
function assertNever(x: never): never {
  throw new Error(`unhandled OSS scan status ${JSON.stringify(x)}`)
}

/** Compact deterministic markdown rendering of the digest. Pure. */
export function signoffAuditMarkdown(d: SignoffAuditDigest): string {
  const list = (xs: readonly string[]): string => (xs.length ? xs.join(', ') : 'none')
  return [
    `## Sign-off hygiene digest \`${d.base.slice(0, 12)}..${d.head.slice(0, 12)}\``,
    '',
    `- verdict.ts untouched: ${d.verdictUntouched ? 'yes' : `NO (${d.verdictFilesTouched.join(', ')})`}`,
    `- src/server/kernel/** files touched: ${d.kernelFilesTouched}`,
    `- scripts/*-baseline.json touched: ${list(d.baselineFiles)}`,
    `- OSS-name scan: ${ossLine(d.ossScan)}`,
    `- files > ${LARGE_FILE_LINES} lines: ${list(d.largeFiles.map(f => `${f.path} (${f.lines})`))}`,
    '',
    `| file | lines at head |`,
    `| --- | --- |`,
    ...d.files.map(f => `| ${f.path} | ${f.lines ?? 'deleted'} |`),
    '',
  ].join('\n')
}

/** Run the one OSS-hygiene checker on the checkout (its exit is the verdict: 0 pass, 1 fail, else no verdict). */
function runOssScan(repoRoot: string, base: string): OssScanStatus {
  const r = spawnSync(process.execPath, [OSS_CHECKER, '--base', base], {
    cwd: repoRoot,
    encoding: 'utf8',
  })
  const tail = (r.status === 0 ? r.stdout : r.stderr).trim().split('\n')[0] ?? ''
  if (r.error) return { kind: 'error', exit: null, detail: r.error.message }
  if (r.status === 0) return { kind: 'pass' }
  if (r.status === 1 && tail.includes('FAIL')) return { kind: 'fail', detail: tail }
  return { kind: 'error', exit: r.status, detail: tail }
}

/** Gather the facts of `base..head` in `repoRoot` and build the digest. Throws on a failed git read. */
export function collectSignoffAuditDigest(o: {
  readonly repoRoot: string
  readonly base: string
  readonly head: string
}): SignoffAuditDigest {
  const sha = (ref: string): string =>
    gateGitRead(o.repoRoot, ['rev-parse', '--verify', `${ref}^{commit}`]).trim()
  const base = sha(o.base)
  const head = sha(o.head)
  const checkout = sha('HEAD')
  const raw = gateGitRead(o.repoRoot, ['diff', '--name-status', '--no-renames', '-z', base, head])
  const parts = raw.split('\0')
  const entries: { status: string; path: string }[] = []
  for (let i = 0; i + 1 < parts.length; i += 2)
    entries.push({ status: parts[i]!, path: parts[i + 1]! })
  const live = entries.filter(e => e.status !== 'D')
  const blobs = catFileBlobs(
    o.repoRoot,
    live.map(e => `${head}:${e.path}`),
  )
  const lines = new Map(live.map((e, k) => [e.path, blobs[k] ?? null]))
  const files = entries.map((e): ChangedFile => {
    const text = lines.get(e.path)
    if (e.status === 'D') return { path: e.path, status: 'deleted', lines: null }
    if (text === undefined || text === null)
      throw new Error(`git cat-file: ${head}:${e.path} is not a blob`)
    return { path: e.path, status: 'changed', lines: countLines(text) }
  })
  const ossScan: OssScanStatus =
    head === checkout
      ? runOssScan(o.repoRoot, base)
      : {
          kind: 'skipped',
          reason: `--head ${head.slice(0, 12)} is not the checked-out HEAD the checker scans`,
        }
  return signoffAuditDigest({ base, head, files, ossScan })
}
