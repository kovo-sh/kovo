/**
 * stale-sweep-sources: everything scripts/stale-script-sweep.mts reads from outside its own process.
 *
 *   repo     the committed `main` tree (never the working tree, so a dirty checkout cannot hide a caller), and the
 *            first-parent history of `main` for the beacon clock
 *   system   systemd user units, `crontab -l` and ~/.local/bin, or the injected `--system-dir`s
 *   ledger   `script-usage.jsonl` of this host and of every pool registry node, over ssh
 *
 * An unreadable system source or ledger is returned as a problem, never as "nothing found": the planner deletes
 * nothing while one is present.
 */
import { execFileSync, spawnSync } from 'node:child_process'
import { readFileSync, readdirSync, readlinkSync } from 'node:fs'
import { homedir } from 'node:os'
import { basename, dirname, join, resolve } from 'node:path'
import { remoteDirExpr, remoteLayoutDir } from './kovo-paths.mts'
import { resolveKovoStateDir } from './kovo-state-dir.mts'
import { loadPoolConfig } from './pool-registry.mts'
import { sshConnectArgs } from './pool-remote-run.mts'
import type { RepoSnapshot, SystemText } from './stale-sweep-callers.mts'
import { BEACON_TAG, LEDGER_FILENAME } from './stale-sweep-beacon.mts'

type Env = NodeJS.ProcessEnv

export const SWEEP_REF = 'refs/heads/main'
const GIT_BUFFER_BYTES = 2 ** 31 - 1 // kovo-cap: physical:NODE_MAX_BUFFER_GUARD (a full tree read; overflow throws)
const SSH_CONNECT_TIMEOUT_MS = 10_000
/** A host that dies mid-read fails the ssh instead of hanging the sweep. */
const SSH_KEEPALIVE = ['-o', 'ServerAliveInterval=15', '-o', 'ServerAliveCountMax=3']
const LEDGER_END = 'KOVO_LEDGER_END'
const TEST_PATH = /(?:^|\/)(?:tests?|__tests__)\//
const CODE_FILE = /\.(?:tsx?|mts|mjs|js|sh|py)$/

export function git(root: string, args: readonly string[], input?: string, env?: Env): Buffer {
  return execFileSync('git', ['-C', root, ...args], {
    input: input ?? '',
    env: env ?? process.env,
    stdio: ['pipe', 'pipe', 'pipe'],
    maxBuffer: GIT_BUFFER_BYTES,
  })
}
export const gitText = (root: string, args: readonly string[], input?: string, env?: Env): string =>
  git(root, args, input, env).toString('utf8').trim()

/** The name the beacon helper derives from `.git/config`: the origin basename, else the main checkout's directory. */
function repoName(root: string): string {
  const url = spawnSync('git', ['-C', root, 'config', '--get', 'remote.origin.url'], {
    encoding: 'utf8',
  }).stdout.trim()
  if (url) return basename(url).replace(/\.git$/, '')
  return basename(dirname(resolve(root, gitText(root, ['rev-parse', '--git-common-dir']))))
}

export interface SweptRepo extends RepoSnapshot {
  /** The `main` commit every fact of this run was read at. */
  readonly head: string
  readonly modes: ReadonlyMap<string, string>
}

export function readRepo(path: string): SweptRepo {
  const root = gitText(resolve(path), ['rev-parse', '--show-toplevel'])
  const head = gitText(root, ['rev-parse', '--verify', `${SWEEP_REF}^{commit}`])
  const blobs = git(root, ['ls-tree', '-r', '-z', head])
    .toString('utf8')
    .split('\0')
    .flatMap(line => {
      const m = /^(\d+) blob ([0-9a-f]+)\t(.*)$/s.exec(line)
      if (!m) return []
      const [, mode = '', sha = '', file = ''] = m
      // Recorded test data never calls anything; test code does.
      return TEST_PATH.test(file) && !CODE_FILE.test(file) && !file.endsWith('.md')
        ? []
        : [{ mode, sha, file }]
    })
  const raw = git(root, ['cat-file', '--batch'], blobs.map(b => `${b.sha}\n`).join(''))
  const files = new Map<string, string>()
  let at = 0
  for (const { sha, file } of blobs) {
    const eol = raw.indexOf(10, at)
    const [seen, , size] = raw.toString('utf8', at, eol).split(' ')
    if (seen !== sha || size === undefined)
      throw new Error(`${root}: cannot read ${file} at ${head}`)
    const body = raw.subarray(eol + 1, eol + 1 + Number(size))
    at = eol + 2 + Number(size)
    if (!body.includes(0)) files.set(file, body.toString('utf8'))
  }
  return {
    root,
    name: repoName(root),
    head,
    files,
    modes: new Map(blobs.map(b => [b.file, b.mode])),
  }
}

export interface BeaconLanding {
  readonly commit: string
  readonly landedAt: number
  /** A later first-parent commit of `main` touched the script. */
  readonly changedSince: boolean
}

/** When each beaconed script's beacon reached the first-parent history of `main`, from git alone. */
export function beaconLandings(
  repo: SweptRepo,
  paths: readonly string[],
): Map<string, BeaconLanding> {
  if (paths.length === 0) return new Map()
  const newest = (pick: readonly string[]): Map<string, { commit: string; at: number }> => {
    const log = git(repo.root, [
      ...['log', '--first-parent', '--diff-merges=first-parent', '--no-renames', '--name-only'],
      ...['-z', '--format=%x01%H %ct', ...pick, repo.head, '--', ...paths],
    ]).toString('utf8')
    const out = new Map<string, { commit: string; at: number }>()
    for (const record of log.split('\x01').slice(1)) {
      const [head = '', ...names] = record.split('\0')
      const [commit = '', seconds] = head.trim().split(' ')
      for (const name of names.map(n => n.replace(/^\n/, '')))
        if (name && !out.has(name)) out.set(name, { commit, at: Number(seconds) * 1000 })
    }
    return out
  }
  const landed = newest([`-S${BEACON_TAG}`])
  const touched = newest([])
  return new Map(
    [...landed].map(([path, { commit, at }]) => [
      path,
      { commit, landedAt: at, changedSince: touched.get(path)?.commit !== commit },
    ]),
  )
}

export interface SystemSources {
  readonly texts: readonly SystemText[]
  readonly problems: readonly string[]
}

const errorCode = (err: unknown): string => String((err as NodeJS.ErrnoException)?.code ?? err)

function walkSystemDir(dir: string, texts: SystemText[], problems: string[]): void {
  let entries
  try {
    entries = readdirSync(dir, { withFileTypes: true })
  } catch (err) {
    if (errorCode(err) !== 'ENOENT') problems.push(`${dir}: ${errorCode(err)}`)
    return
  }
  for (const entry of entries) {
    const path = join(dir, entry.name)
    try {
      if (entry.isDirectory()) walkSystemDir(path, texts, problems)
      else if (entry.isSymbolicLink()) texts.push({ path, text: readlinkSync(path) })
      else if (entry.isFile()) {
        const body = readFileSync(path)
        if (!body.includes(0)) texts.push({ path, text: body.toString('utf8') })
      }
    } catch (err) {
      problems.push(`${path}: ${errorCode(err)}`)
    }
  }
}

/** `dirs` (from `--system-dir`) replace every live source; none given = the real ones of this user. */
export function readSystem(dirs: readonly string[], env: Env): SystemSources {
  const texts: SystemText[] = []
  const problems: string[] = []
  const home = env.HOME || homedir()
  const live = [join(home, '.config', 'systemd', 'user'), join(home, '.local', 'bin')]
  for (const dir of dirs.length ? dirs : live) walkSystemDir(resolve(dir), texts, problems)
  if (dirs.length === 0) {
    const cron = spawnSync('crontab', ['-l'], { encoding: 'utf8', env })
    if (cron.status === 0) texts.push({ path: 'crontab', text: cron.stdout })
    else if (errorCode(cron.error) !== 'ENOENT' && !/no crontab for/i.test(cron.stderr ?? ''))
      problems.push(`crontab: ${cron.error?.message ?? cron.stderr.trim()}`)
  }
  return { texts, problems }
}

export interface UsageRow {
  readonly path: string
  readonly repo: string
  readonly at: number
}
export type HostLedger =
  | { readonly kind: 'read'; readonly host: string; readonly rows: readonly UsageRow[] }
  | { readonly kind: 'unreadable'; readonly host: string; readonly reason: string }

function parseLedger(host: string, text: string): HostLedger {
  const rows: UsageRow[] = []
  for (const [i, line] of text.split('\n').entries()) {
    if (!line.trim()) continue
    try {
      const { path, repo, ts } = JSON.parse(line) as Record<string, unknown>
      const at = Date.parse(String(ts))
      if (typeof path !== 'string' || typeof repo !== 'string' || Number.isNaN(at))
        throw new Error('not a usage row')
      rows.push({ path, repo, at })
    } catch {
      // A torn row may be the one recorded run of a script, so the whole host counts as unreadable.
      return { kind: 'unreadable', host, reason: `malformed ${LEDGER_FILENAME} line ${i + 1}` }
    }
  }
  return { kind: 'read', host, rows }
}

function readLocalLedger(env: Env): HostLedger {
  try {
    return parseLedger(
      'local',
      readFileSync(join(resolveKovoStateDir(env), LEDGER_FILENAME), 'utf8'),
    )
  } catch (err) {
    return errorCode(err) === 'ENOENT'
      ? { kind: 'read', host: 'local', rows: [] }
      : { kind: 'unreadable', host: 'local', reason: errorCode(err) }
  }
}

/** This host plus every enabled registry node, brokers included (operators run scripts there too). */
export function readLedgers(env: Env): HostLedger[] {
  const remotes = loadPoolConfig({ env, includeBrokerNodes: true }).filter(n => !n.local)
  return [
    readLocalLedger(env),
    ...remotes.map((node): HostLedger => {
      const file = `${remoteDirExpr(remoteLayoutDir(node, 'state'))}/${LEDGER_FILENAME}`
      const script = `if [ -e ${file} ]; then cat ${file} || exit 1; fi; echo ${LEDGER_END}`
      const r = spawnSync(
        env.KOVO_SSH_BIN || 'ssh',
        [
          ...sshConnectArgs(SSH_CONNECT_TIMEOUT_MS),
          ...SSH_KEEPALIVE,
          '--',
          node.host ?? node.name,
          script,
        ],
        { encoding: 'utf8', env, maxBuffer: GIT_BUFFER_BYTES },
      )
      const end = r.stdout?.lastIndexOf(LEDGER_END) ?? -1
      if (r.status !== 0 || end < 0) {
        const why = r.error?.message ?? r.stderr.trim().split('\n').at(-1)
        return { kind: 'unreadable', host: node.name, reason: why || `ssh exit ${r.status}` }
      }
      return parseLedger(node.name, r.stdout.slice(0, end))
    }),
  ]
}

/** Whether a row records a run of `path`; a repo name no swept repo carries could be any of them. */
export function rowMatches(
  row: UsageRow,
  repo: string,
  path: string,
  swept: ReadonlySet<string>,
): boolean {
  return row.path === path && (row.repo === repo || !swept.has(row.repo))
}
