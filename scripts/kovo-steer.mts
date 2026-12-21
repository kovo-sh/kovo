#!/usr/bin/env node
// @coord-callable: steer a running dispatched worker (Claude / Codex / AgY) through its operator inbox
/**
 * kovo-steer (WORKER-STEER-3: a): send one operator message into a running dispatched worker's session, or list what
 * a stream was sent. Zero daemons, zero sockets: the message is one JSONL line appended to the worker's
 * `<worktree>/.kovo-inbox.jsonl` (`fs.appendFileSync` on this node, one-shot `ssh <host> "cat >> <inbox>"` on a pool
 * node); the worker's lifecycle hook (scripts/lib/worker-inbox-hook.mts) delivers it exactly once, append-only, at its
 * next tool / model / stop boundary. Every message is also appended to the durable audit trail
 * `${KOVO_STATE_DIR:-~/.config/kovo}/worker-inbox/<stream>.jsonl`.
 *
 *   node scripts/kovo-steer.mts <stream> "<message>" [--urgent | --terminate] [--from <sender>] [--json]
 *   node scripts/kovo-steer.mts <stream> --list [--json]
 *
 * Resolution (scripts/lib/worker-inbox.mts): the dispatcher's pointer record `<state>/worker-inbox/<stream>.active.json`
 * -> its newest run-batch job log -> the worker's last `WORKER_INBOX` marker (node, ssh host, inbox path, session).
 * No live worker: a saved Codex thread on this node is reached with `codex queue --thread <id> --message <text>`;
 * otherwise the saved session id and its resume command are reported and the message stays in the audit trail only.
 *
 * Exit: 0 delivered (inbox append or codex queue) / listed, 3 not delivered (recorded in the audit trail), 2 usage,
 * 1 error.
 */
import { spawnSync } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { type BootIdentity, ownerAlive } from './lib/boot-safe-lock.mts'
import { loadPoolConfig } from './lib/pool-registry.mts'
import { shellQuote, sshConnectArgs } from './lib/pool-remote-run.mts'
import {
  type SteerMode,
  type SteerRecord,
  type WorkerBackend,
  type WorkerInboxFacts,
  appendSteerRecord,
  assertStreamName,
  cursorPathFor,
  findJobLog,
  inboxDeliveryStatus,
  newSteerRecord,
  parseInboxMarker,
  parseSteerLine,
  readCursor,
  readDispatchedRecord,
  serializeSteerRecord,
  steerAuditPath,
} from './lib/worker-inbox.mts'

type Env = Readonly<Record<string, string | undefined>>
// dispatch-codex.mjs ships no typings (tsconfig has no allowJs): the one codex-binary resolver, through a typed import.
type CodexLib = { resolveCodexBin(env: Env): string }
const codexLib = (await import(
  new URL('./lib/dispatch-codex.mjs', import.meta.url).href
)) as CodexLib

export const STEER_UNDELIVERED_EXIT = 3
const USAGE_EXIT = 2
/** One-shot ssh ceiling for an append / inbox read (BatchMode, no retries). */
const STEER_SSH_TIMEOUT_MS = 15_000

const USAGE = `usage:
  node scripts/kovo-steer.mts <stream> "<message>" [--urgent | --terminate] [--from <sender>] [--json]
  node scripts/kovo-steer.mts <stream> --list [--json]
`

export type SteerArgs =
  | {
      readonly kind: 'send'
      readonly stream: string
      readonly text: string
      readonly mode: SteerMode
      readonly from: string
      readonly json: boolean
    }
  | { readonly kind: 'list'; readonly stream: string; readonly json: boolean }

class UsageError extends Error {}

export function parseSteerArgs(argv: readonly string[]): SteerArgs {
  const pos: string[] = []
  let urgent = false
  let terminate = false
  let list = false
  let json = false
  let from = 'operator'
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (a === '--urgent') urgent = true
    else if (a === '--terminate') terminate = true
    else if (a === '--list') list = true
    else if (a === '--json') json = true
    else if (a === '--from') {
      const v = argv[++i]
      if (!v?.trim()) throw new UsageError('--from needs a sender name')
      from = v
    } else if (a.startsWith('--')) throw new UsageError(`unknown flag ${a}`)
    else pos.push(a)
  }
  const [stream, text, ...extra] = pos
  if (!stream) throw new UsageError('missing <stream>')
  try {
    assertStreamName(stream)
  } catch (err) {
    throw new UsageError((err as Error).message)
  }
  if (extra.length) throw new UsageError(`unexpected arguments: ${extra.join(' ')}`)
  if (list) {
    if (text !== undefined || urgent || terminate)
      throw new UsageError('--list takes no message or mode flags')
    return { kind: 'list', stream, json }
  }
  if (text === undefined || !text.trim()) throw new UsageError('missing "<message>"')
  if (urgent && terminate) throw new UsageError('--urgent and --terminate are exclusive')
  const mode: SteerMode = terminate ? 'terminate' : urgent ? 'urgent' : 'steer'
  return { kind: 'send', stream, text, mode, from, json }
}

/** Where a stream's worker stands, as far as this coordinator can attest. */
export type SteerTarget =
  | { readonly kind: 'live'; readonly facts: WorkerInboxFacts }
  | { readonly kind: 'starting'; readonly backend: WorkerBackend; readonly reason: string }
  | {
      readonly kind: 'exited'
      readonly backend: WorkerBackend
      readonly node: string | null
      readonly sessionId: string | null
    }
  | { readonly kind: 'unknown'; readonly reason: string }

export interface SteerPorts {
  readonly env: Env
  /** Boot-safe owner liveness (`ownerAlive`): a PID reused after a reboot is no live dispatcher. */
  readonly isAlive: (pid: number, owner: BootIdentity | null) => boolean
  readonly spawnSync: typeof spawnSync
}

export function resolveSteerTarget(stream: string, ports: SteerPorts): SteerTarget {
  const read = readDispatchedRecord(stream, ports.env)
  if (read.kind === 'missing')
    return { kind: 'unknown', reason: `no dispatch record for stream ${stream}` }
  if (read.kind === 'corrupt')
    return { kind: 'unknown', reason: `corrupt dispatch record: ${read.reason}` }
  const r = read.record
  const log = r.jobLog ?? findJobLog(r.jobLogDir, r.pid, stream)
  const facts = log && existsSync(log) ? parseInboxMarker(readFileSync(log, 'utf8'), stream) : null
  const running = r.state === 'running' && ports.isAlive(r.pid, r.owner)
  if (running && facts?.state === 'running') return { kind: 'live', facts }
  if (running)
    return {
      kind: 'starting',
      backend: r.backend,
      reason: log
        ? 'the worker announced no inbox yet (still starting, or a --safe-mode Claude mode that loads no hooks)'
        : 'run-batch has not opened the job log yet',
    }
  return {
    kind: 'exited',
    backend: r.backend,
    node: facts?.node ?? null,
    sessionId: facts?.sessionId ?? r.sessionId,
  }
}

/** ssh target for a live worker: its announced host, else the pool registry entry of its node. */
function sshHostOf(facts: WorkerInboxFacts, env: Env): string {
  if (facts.host) return facts.host
  const n = loadPoolConfig({ env, warn: () => {} }).find(x => !x.local && x.name === facts.node)
  if (!n) throw new Error(`node ${facts.node} is not a remote node in the pool registry`)
  return n.host ?? n.name
}

function ssh(host: string, cmd: string, input: string, ports: SteerPorts): string {
  const args = [...sshConnectArgs(STEER_SSH_TIMEOUT_MS), '--', host, cmd]
  const r = ports.spawnSync(ports.env.KOVO_SSH_BIN || 'ssh', args, {
    input,
    encoding: 'utf8',
    env: ports.env as NodeJS.ProcessEnv,
    timeout: STEER_SSH_TIMEOUT_MS,
  })
  if (r.status === 0) return String(r.stdout ?? '')
  const why =
    String(r.stderr ?? '')
      .trim()
      .split('\n')[0] ||
    r.error?.message ||
    `exit ${r.status}`
  throw new Error(`ssh ${host}: ${why}`)
}

export type SteerDelivery =
  | {
      readonly kind: 'inbox'
      readonly transport: 'local' | 'ssh'
      readonly node: string
      readonly inboxPath: string
    }
  | { readonly kind: 'codex-queue'; readonly threadId: string }
  | {
      readonly kind: 'undelivered'
      readonly reason: string
      readonly resume: {
        readonly backend: WorkerBackend
        readonly sessionId: string
        readonly node: string | null
        readonly hint: string
      } | null
    }

function resumeHint(backend: WorkerBackend, sessionId: string): string {
  switch (backend) {
    case 'claude':
      return `claude --resume ${sessionId}`
    case 'codex':
      return `codex queue --thread ${sessionId} --message <text>`
    case 'agy':
      return `agy --resume ${sessionId}`
  }
}

export function deliverSteer(
  stream: string,
  record: SteerRecord,
  ports: SteerPorts,
): SteerDelivery {
  const t = resolveSteerTarget(stream, ports)
  switch (t.kind) {
    case 'live': {
      const f = t.facts
      if (f.node === 'local' && !f.host) {
        appendSteerRecord(f.inboxPath, record)
        return { kind: 'inbox', transport: 'local', node: f.node, inboxPath: f.inboxPath }
      }
      ssh(
        sshHostOf(f, ports.env),
        `cat >> ${shellQuote(f.inboxPath)}`,
        serializeSteerRecord(record),
        ports,
      )
      return { kind: 'inbox', transport: 'ssh', node: f.node, inboxPath: f.inboxPath }
    }
    case 'starting':
      return { kind: 'undelivered', reason: t.reason, resume: null }
    case 'unknown':
      return { kind: 'undelivered', reason: t.reason, resume: null }
    case 'exited': {
      if (!t.sessionId)
        return {
          kind: 'undelivered',
          reason: 'the worker exited and saved no session id',
          resume: null,
        }
      const local = t.node === null || t.node === 'local'
      if (t.backend === 'codex' && local) {
        const bin = codexLib.resolveCodexBin(ports.env)
        const args = ['queue', '--thread', t.sessionId, '--message', record.text]
        const r = ports.spawnSync(bin, args, {
          encoding: 'utf8',
          env: ports.env as NodeJS.ProcessEnv,
          stdio: ['ignore', 'pipe', 'pipe'],
        })
        if (r.status !== 0) {
          const why =
            String(r.stderr ?? '')
              .trim()
              .split('\n')[0] ||
            r.error?.message ||
            `exit ${r.status}`
          throw new Error(`codex queue: ${why}`)
        }
        return { kind: 'codex-queue', threadId: t.sessionId }
      }
      const resume = {
        backend: t.backend,
        sessionId: t.sessionId,
        node: t.node,
        hint: resumeHint(t.backend, t.sessionId),
      }
      const where = local ? '' : ` on node ${t.node}`
      return {
        kind: 'undelivered',
        reason: `the worker exited; its session is saved${where}`,
        resume,
      }
    }
  }
}

export interface ListedSteer extends SteerRecord {
  readonly delivery: 'delivered' | 'pending' | 'unknown'
}

/** The audit trail, each record marked delivered / pending against the live inbox (unknown without a live worker). */
export function listSteers(stream: string, auditPath: string, ports: SteerPorts): ListedSteer[] {
  const audit = existsSync(auditPath) ? readFileSync(auditPath, 'utf8') : ''
  const records = audit
    .split('\n')
    .filter(l => l.trim())
    .map(parseSteerLine)
    .flatMap(l => (l.kind === 'record' ? [l.record] : []))
  const t = resolveSteerTarget(stream, ports)
  let status = new Map<string, 'delivered' | 'pending'>()
  if (t.kind === 'live') {
    const f = t.facts
    if (f.node === 'local' && !f.host) {
      const inbox = existsSync(f.inboxPath) ? readFileSync(f.inboxPath, 'utf8') : ''
      status = inboxDeliveryStatus(inbox, readCursor(f.inboxPath))
    } else {
      // A NUL separates the cursor (written with its own trailing newline) from the inbox bytes, so the inbox text
      // keeps its exact byte offsets (an `echo` separator shifted them by one: the last delivered steer read pending).
      const cmd = `cat ${shellQuote(cursorPathFor(f.inboxPath))} 2>/dev/null; printf '\\000'; cat ${shellQuote(f.inboxPath)} 2>/dev/null; true`
      const out = ssh(sshHostOf(f, ports.env), cmd, '', ports)
      const sep = out.indexOf('\0')
      if (sep < 0) throw new Error(`kovo-steer: remote inbox listing has no cursor separator`)
      const cursorText = out.slice(0, sep).trim()
      const cursor = Number(cursorText || '0')
      if (!Number.isSafeInteger(cursor) || cursor < 0)
        throw new Error(`kovo-steer: corrupt remote cursor ${JSON.stringify(cursorText)}`)
      status = inboxDeliveryStatus(out.slice(sep + 1), cursor)
    }
  }
  return records.map(r => ({ ...r, delivery: status.get(r.id) ?? 'unknown' }))
}

const deliveryLine = (stream: string, r: SteerRecord, d: SteerDelivery): string => {
  switch (d.kind) {
    case 'inbox':
      return `[kovo-steer] DELIVERED stream=${stream} id=${r.id} mode=${r.mode} node=${d.node} via=${d.transport} inbox=${d.inboxPath}`
    case 'codex-queue':
      return `[kovo-steer] QUEUED stream=${stream} id=${r.id} mode=${r.mode} codex_thread=${d.threadId}`
    case 'undelivered': {
      const resume = d.resume
        ? ` session=${d.resume.sessionId}${d.resume.node ? ` node=${d.resume.node}` : ''} resume=${JSON.stringify(d.resume.hint)}`
        : ''
      return `[kovo-steer] NOT_DELIVERED stream=${stream} id=${r.id} reason=${JSON.stringify(d.reason)}${resume} (recorded in the audit trail)`
    }
  }
}

export function runSteer(
  argv: readonly string[],
  ports: SteerPorts,
  out: (s: string) => void,
): number {
  let args: SteerArgs
  try {
    args = parseSteerArgs(argv)
  } catch (err) {
    if (!(err instanceof UsageError)) throw err
    out(`kovo-steer: ${err.message}\n${USAGE}`)
    return USAGE_EXIT
  }
  const auditPath = steerAuditPath(args.stream, ports.env)
  if (args.kind === 'list') {
    const rows = listSteers(args.stream, auditPath, ports)
    if (args.json)
      out(`${JSON.stringify({ stream: args.stream, auditPath, steers: rows }, null, 2)}\n`)
    else
      out(
        rows.length
          ? `${rows.map(r => `${r.ts} ${r.delivery.padEnd(9)} ${r.mode.padEnd(9)} ${r.from}: ${r.text}`).join('\n')}\n`
          : `[kovo-steer] no steers recorded for ${args.stream} (${auditPath})\n`,
      )
    return 0
  }
  const record = newSteerRecord({ text: args.text, mode: args.mode, from: args.from })
  appendSteerRecord(auditPath, record) // durable audit first: a failed delivery is still on record
  const delivery = deliverSteer(args.stream, record, ports)
  if (args.json)
    out(`${JSON.stringify({ stream: args.stream, record, delivery, auditPath }, null, 2)}\n`)
  else out(`${deliveryLine(args.stream, record, delivery)}\n`)
  return delivery.kind === 'undelivered' ? STEER_UNDELIVERED_EXIT : 0
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  try {
    process.exitCode = runSteer(
      process.argv.slice(2),
      { env: process.env, isAlive: ownerAlive, spawnSync },
      s => process.stdout.write(s),
    )
  } catch (err) {
    process.stderr.write(`kovo-steer: ${(err as Error).message}\n`)
    process.exitCode = 1
  }
}
