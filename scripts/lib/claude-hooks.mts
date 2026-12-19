#!/usr/bin/env node
/**
 * Deterministic Claude Code hooks for Kovo worker sessions (wired by the tracked `.claude/settings.json`):
 *
 *   node scripts/lib/claude-hooks.mts PreToolUse   # matcher Bash: exit 2 blocks forbidden worker commands
 *   node scripts/lib/claude-hooks.mts PostToolUse  # matcher Edit|Write: warn when a src/ or scripts/ file crosses 800L
 *   node scripts/lib/claude-hooks.mts Stop         # agents/* branch with dirty tracked files: ask once to commit
 *
 * Worker rules are enforced inside a LINKED git worktree (dispatch workers) or whenever `KOVO_WORKER_GUARD=1`
 * (set by scripts/dispatch-worker.mjs on every Claude worker, incl. `--mode ops`, which runs Bash in the main
 * checkout). An unmarked main checkout (room host / orchestrator, which owns pushes and merges) is never blocked. Fail-safe: malformed input, a missing git, or
 * any internal error writes a one-line diagnostic to stderr and exits 0 — a hook never breaks a session.
 */
import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { isAbsolute, relative, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { countSourceLines } from './dispatch-velocity-preamble.mts'
import { WORKER_SELF_CHECK_COMMAND } from './worker-self-check-contract.mts'

/** Mirrors the AGENTS.md / opus-seam R8 per-file layer cap. */
export const FILE_LINE_CAP = 800 // kovo-cap: physical:R8_LAYER_FILE_LINE_CAP
/** Env marker scripts/dispatch-worker.mjs sets on every Claude worker; `'1'` enforces PreToolUse blocks anywhere. */
export const WORKER_GUARD_ENV = 'KOVO_WORKER_GUARD'
export const BLOCK_EXIT_CODE = 2
const CODE_FILE_RE = /\.(?:[cm]?[jt]sx?|sh)$/
const CODE_DIRS = ['src/', 'scripts/']
/** Separators that start a new simple command. */
const SEPARATORS = new Set(['&&', '||', ';', '|', '&', '\n', '(', ')'])
/** Prefix commands whose argv continues with the real command. */
const PASSTHROUGH = new Set([
  'time',
  'nice',
  'nohup',
  'command',
  'exec',
  'env',
  'sudo',
  'xargs',
  'npx',
  'sandbox-dev',
])
const SHELLS = new Set(['bash', 'sh', 'zsh', 'dash'])
/** Global `git` options whose value is the NEXT argv word when not written `--opt=value`. */
const GIT_VALUE_OPTS = new Set([
  '-C',
  '-c',
  '--git-dir',
  '--work-tree',
  '--namespace',
  '--config-env',
  '--super-prefix',
])
const MAIN_BRANCHES = new Set(['main', 'origin/main'])
/** Read-only `git stash` subcommands. */
const STASH_READ = new Set(['list', 'show'])

export interface HookInput {
  cwd?: string
  stop_hook_active?: boolean
  tool_input?: { command?: unknown; file_path?: unknown }
}

export interface HookResult {
  exitCode: number
  stdout?: string
  stderr?: string
}

export interface GitContext {
  /** True when `cwd` is a linked worktree (git-dir != git-common-dir). */
  isLinkedWorktree(): boolean
  branch(): string | null
  run(args: string[]): string | null
}

export function gitContext(cwd: string): GitContext {
  const run = (args: string[]): string | null => {
    const r = spawnSync('git', ['-C', cwd, ...args], { encoding: 'utf8', timeout: 3000 })
    return r.status === 0 ? r.stdout.replace(/\n$/, '') : null
  }
  return {
    isLinkedWorktree() {
      const out = run(['rev-parse', '--path-format=absolute', '--git-dir', '--git-common-dir'])
      const [gitDir, common] = (out ?? '').split('\n')
      return Boolean(gitDir && common && gitDir !== common)
    },
    branch: () => run(['rev-parse', '--abbrev-ref', 'HEAD']),
    run,
  }
}

/** Minimal POSIX-ish tokenizer: quotes, backslashes, and command separators as their own tokens. */
export function tokenizeShell(command: string): string[] {
  const tokens: string[] = []
  let cur = ''
  let has = false
  let quote: string | null = null
  const flush = () => {
    if (has) tokens.push(cur)
    cur = ''
    has = false
  }
  for (let i = 0; i < command.length; i += 1) {
    const c = command[i]
    if (quote) {
      if (c === quote) quote = null
      else if (c === '\\' && quote === '"' && i + 1 < command.length) cur += command[++i]
      else cur += c
      continue
    }
    if (c === "'" || c === '"') {
      quote = c
      has = true
    } else if (c === '\\' && i + 1 < command.length) {
      cur += command[++i]
      has = true
    } else if (c === ' ' || c === '\t') flush()
    else if (c === '\n' || c === ';' || c === '(' || c === ')') {
      flush()
      tokens.push(c)
    } else if (c === '&' && (command[i - 1] === '>' || command[i + 1] === '>')) {
      cur += c // redirection (`2>&1`, `&>file`), not a separator
      has = true
    } else if ((c === '&' || c === '|') && command[i + 1] === c) {
      flush()
      tokens.push(c + c)
      i += 1
    } else if (c === '&' || c === '|') {
      flush()
      tokens.push(c)
    } else {
      cur += c
      has = true
    }
  }
  flush()
  return tokens
}

/** Split tokens into simple commands, dropping leading `VAR=value` assignments and passthrough prefixes. */
export function simpleCommands(command: string): string[][] {
  const out: string[][] = []
  let cur: string[] = []
  for (const t of tokenizeShell(command)) {
    if (SEPARATORS.has(t)) {
      if (cur.length) out.push(cur)
      cur = []
    } else cur.push(t)
  }
  if (cur.length) out.push(cur)
  return out.map(stripPrefixes).filter(argv => argv.length > 0)
}

function stripPrefixes(argv: string[]): string[] {
  let i = 0
  for (;;) {
    while (i < argv.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(argv[i])) i += 1
    const head = argv[i]
    if (head === 'timeout') {
      i += 1
      while (i < argv.length && argv[i].startsWith('-')) i += 1
      i += 1 // duration
    } else if (head !== undefined && PASSTHROUGH.has(head)) {
      i += 1
      while (i < argv.length && argv[i].startsWith('-')) i += 1
    } else return argv.slice(i)
  }
}

const base = (p: string) => p.slice(p.lastIndexOf('/') + 1)

/** `<<[-]WORD` heredoc operator; a quoted / escaped WORD makes the body literal (no substitutions). */
const HEREDOC_RE = /^<<(-?)[ \t]*((?:[^\s;&|<>()'"\\]|'[^']*'|"[^"]*"|\\.)+)/

interface Heredoc {
  /** Rest of the operator's own line (still shell syntax). */
  tail: string
  body: string
  quoted: boolean
  end: number
}

function heredocAt(command: string, at: number): Heredoc | null {
  const m = HEREDOC_RE.exec(command.slice(at))
  const nl = m ? command.indexOf('\n', at + m[0].length) : -1
  if (!m || nl < 0) return null
  const delim = m[2].replace(/['"\\]/g, '')
  const doc = { tail: command.slice(at + m[0].length, nl), quoted: delim !== m[2] }
  for (let start = nl + 1; start <= command.length;) {
    const lineEnd = command.indexOf('\n', start) < 0 ? command.length : command.indexOf('\n', start)
    const line = command.slice(start, lineEnd)
    if ((m[1] ? line.replace(/^\t+/, '') : line) === delim)
      return { ...doc, body: command.slice(nl + 1, start), end: lineEnd }
    start = lineEnd + 1
  }
  return { ...doc, body: command.slice(nl + 1), end: command.length }
}

/**
 * Bodies of command substitutions (`` `cmd` `` and `$(cmd)`) the shell would execute: unquoted or inside double
 * quotes, never inside single quotes or quoted-delimiter heredoc bodies (`<<'EOF'` is literal data). Unquoted
 * heredoc bodies are scanned with quotes as literal characters. `$(..)` nesting is tracked by paren depth.
 */
function commandSubstitutions(command: string, quotesLiteral = false): string[] {
  const out: string[] = []
  let quote: string | null = null
  for (let i = 0; i < command.length; i += 1) {
    const c = command[i]
    if (quote === "'") {
      if (c === "'") quote = null
    } else if (c === '\\') i += 1
    else if (!quotesLiteral && c === '"') quote = quote ? null : '"'
    else if (!quotesLiteral && c === "'" && !quote) quote = "'"
    else if (!quote && !quotesLiteral && command.startsWith('<<<', i)) i += 2
    else if (!quote && !quotesLiteral && command.startsWith('<<', i)) {
      const doc = heredocAt(command, i)
      if (!doc) continue
      out.push(...commandSubstitutions(doc.tail))
      if (!doc.quoted) out.push(...commandSubstitutions(doc.body, true))
      i = doc.end
    } else if (c === '`') {
      let j = i + 1
      while (j < command.length && command[j] !== '`') j += command[j] === '\\' ? 2 : 1
      out.push(command.slice(i + 1, j))
      i = j
    } else if (c === '$' && command[i + 1] === '(') {
      let depth = 1
      let j = i + 2
      for (; j < command.length && depth > 0; j += 1) {
        if (command[j] === '(') depth += 1
        else if (command[j] === ')') depth -= 1
      }
      out.push(command.slice(i + 2, depth === 0 ? j - 1 : j))
      i = j - 1
    }
  }
  return out
}

/** Reason string when `argv` is a forbidden worker command, else null. `bash -c '<cmd>'` is analysed recursively. */
export function forbiddenReason(argv: string[], git: () => GitContext): string | null {
  const [head, ...rest] = argv
  if (head === 'eval') return classifyCommand(rest.join(' '), git)
  if (SHELLS.has(base(head))) {
    const c = rest.indexOf('-c')
    if (c >= 0) return rest[c + 1] ? classifyCommand(rest[c + 1], git) : null
    const script = rest.find(a => !a.startsWith('-'))
    return script ? forbiddenReason([script, ...rest.slice(rest.indexOf(script) + 1)], git) : null
  }
  if (base(head) === 'worker-gate.sh') {
    if (rest.includes('--preflight') || rest.includes('--print-static-checks')) return null
    return (
      'full `worker-gate.sh` is merge-gate only (it runs once on the merged tree). Run ' +
      `\`${WORKER_SELF_CHECK_COMMAND}\` + \`bash scripts/sim-gate.sh\` instead (coding sessions never run the unsharded ` +
      '`--preflight` either; the sharded pre-enqueue check runs it after you exit).'
    )
  }
  if (
    head === 'npm' &&
    (rest[0] === 'test' || rest[0] === 't' || (rest[0] === 'run' && rest[1] === 'test'))
  ) {
    const args = rest.slice(rest[0] === 'run' ? 2 : 1).filter(a => a !== '--')
    if (args.some(a => !a.startsWith('-'))) return null
    return 'bare `npm test` sweeps the whole repo. Run only the test files you touched: `node --test tests/<file>.test.ts`.'
  }
  if (head === 'git') return gitForbiddenReason(rest, git)
  return null
}

function gitForbiddenReason(rest: string[], git: () => GitContext): string | null {
  let i = 0
  while (i < rest.length && rest[i].startsWith('-')) i += GIT_VALUE_OPTS.has(rest[i]) ? 2 : 1
  const sub = rest[i]
  const args = rest.slice(i + 1)
  if (sub === 'push')
    return '`git push` is orchestrator-only. Commit on your `agents/*` branch and hand off; never push.'
  if (sub === 'stash' && !STASH_READ.has(args[0] ?? '')) {
    return '`git stash` is shared across every worktree and session. Use a WIP commit on your branch instead.'
  }
  if ((sub === 'checkout' || sub === 'switch') && args.some(a => MAIN_BRANCHES.has(a))) {
    return 'workers never check out `main`; stay on your `agents/*` branch (merges go through scripts/merge-stream.sh).'
  }
  if (sub === 'merge' && git().branch() === 'main') {
    return 'never merge on `main` from a worker; merges go only through `scripts/merge-stream.sh <branch>`.'
  }
  return null
}

/** First forbidden reason across every simple command (and command substitution) in `command`, else null. */
export function classifyCommand(command: string, git: () => GitContext): string | null {
  for (const argv of simpleCommands(command)) {
    const reason = forbiddenReason(argv, git)
    if (reason) return reason
  }
  for (const inner of commandSubstitutions(command)) {
    const reason = classifyCommand(inner, git)
    if (reason) return reason
  }
  return null
}

function lazyGit(cwd: string): () => GitContext {
  let ctx: GitContext | null = null
  return () => (ctx ??= gitContext(cwd))
}

export function preToolUse(
  input: HookInput,
  cwd: string,
  git = lazyGit(cwd),
  env: NodeJS.ProcessEnv = process.env,
): HookResult {
  const command = input.tool_input?.command
  if (typeof command !== 'string' || !command.trim()) return { exitCode: 0 }
  const reason = classifyCommand(command, git)
  if (!reason || (env[WORKER_GUARD_ENV] !== '1' && !git().isLinkedWorktree()))
    return { exitCode: 0 }
  return { exitCode: BLOCK_EXIT_CODE, stderr: `[kovo-hooks] blocked: ${reason}\n` }
}

export function postToolUse(input: HookInput, cwd: string, git = lazyGit(cwd)): HookResult {
  const filePath = input.tool_input?.file_path
  if (typeof filePath !== 'string' || !CODE_FILE_RE.test(filePath)) return { exitCode: 0 }
  const abs = isAbsolute(filePath) ? filePath : resolve(cwd, filePath)
  const root = git().run(['rev-parse', '--show-toplevel']) ?? cwd
  const rel = relative(root, abs).split('\\').join('/')
  if (rel.startsWith('..') || !CODE_DIRS.some(d => rel.startsWith(d))) return { exitCode: 0 }
  let lines: number
  try {
    lines = countSourceLines(readFileSync(abs, 'utf8'))
  } catch (err) {
    return {
      exitCode: 0,
      stderr: `[kovo-hooks] PostToolUse: cannot read ${rel} (${(err as NodeJS.ErrnoException).code})\n`,
    }
  }
  if (lines <= FILE_LINE_CAP) return { exitCode: 0 }
  const before = countSourceLines(git().run(['show', `HEAD:${rel}`]) ?? '')
  if (before >= lines) return { exitCode: 0 }
  const what =
    before > FILE_LINE_CAP
      ? `grew ${before} -> ${lines} lines (already over`
      : `now has ${lines} lines (newly over`
  const msg =
    `[kovo-hooks] ${rel} ${what} the ${FILE_LINE_CAP}-line cap). Extract the new logic into a fresh sibling module ` +
    'and keep this file to a short wiring call.'
  const json = { hookSpecificOutput: { hookEventName: 'PostToolUse', additionalContext: msg } }
  return { exitCode: 0, stdout: `${JSON.stringify(json)}\n`, stderr: `${msg}\n` }
}

export function stop(input: HookInput, cwd: string, git = lazyGit(cwd)): HookResult {
  if (input.stop_hook_active) return { exitCode: 0 } // already asked once; never loop
  const branch = git().branch()
  if (!branch?.startsWith('agents/')) return { exitCode: 0 }
  const dirty = git().run(['status', '--porcelain', '--untracked-files=no'])
  if (!dirty) return { exitCode: 0 }
  const count = dirty.split('\n').filter(Boolean).length
  const reason =
    `[kovo-hooks] ${count} tracked file(s) on ${branch} are uncommitted. Run the validation, then commit on ` +
    `${branch} before finishing (or say explicitly why the changes must stay uncommitted).`
  return { exitCode: 0, stdout: `${JSON.stringify({ decision: 'block', reason })}\n` }
}

const HANDLERS: Record<string, (input: HookInput, cwd: string) => HookResult> = {
  PreToolUse: preToolUse,
  PostToolUse: postToolUse,
  Stop: stop,
}

export function runHook(event: string, stdinText: string, fallbackCwd: string): HookResult {
  const handler = HANDLERS[event]
  if (!handler)
    return {
      exitCode: 0,
      stderr: `[kovo-hooks] unknown event ${JSON.stringify(event)}; allowing\n`,
    }
  let input: HookInput
  try {
    input = (JSON.parse(stdinText || '{}') ?? {}) as HookInput
  } catch {
    return { exitCode: 0, stderr: `[kovo-hooks] ${event}: stdin is not JSON; allowing\n` }
  }
  const cwd = typeof input.cwd === 'string' && input.cwd ? input.cwd : fallbackCwd
  return handler(input, cwd)
}

function main(): void {
  let result: HookResult
  try {
    result = runHook(process.argv[2] ?? '', readFileSync(0, 'utf8'), process.cwd())
  } catch (err) {
    result = {
      exitCode: 0,
      stderr: `[kovo-hooks] internal error (${(err as Error).name}); allowing\n`,
    }
  }
  if (result.stdout) process.stdout.write(result.stdout)
  if (result.stderr) process.stderr.write(result.stderr)
  process.exitCode = result.exitCode
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) main()
