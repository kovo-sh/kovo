/**
 * Host-side read-only repo shell: `KovoScanRuntime.sandbox.execBash` for hosted runtimes that stage a `repoDir` on disk
 * but run without a worker shell session (arena races, `kovo-bench`). Without it a white-box engine that drives source
 * through `bash` (`coding-swarm-minimal`) sees `exit 127 … unavailable without a workspace sandbox` for every `grep`.
 *
 * Safety model (fail closed, never a host shell):
 *   - NO `/bin/sh`: the command line is tokenized here (quotes, backslash escapes) and every expansion (`$`, backticks,
 *     subshells, `||`, `&`, file redirection) is refused. Only `|` pipelines, `&&` / `;` sequences, `cd`, and the
 *     stream redirections `2>/dev/null` / `2>&1` are understood;
 *   - each stage is an allowlisted read-only tool whose options are parsed against a per-tool allowlist (unknown
 *     options are refused — no `sed -i`, `find -exec`, `rg --pre`, `sort -o`, symlink-following `grep -R`/`rg -L`);
 *   - every path operand / path-valued option is realpath-resolved and must stay inside `realpath(repoDir)`;
 *     `cd` and `req.cwd` are held to the same jail;
 *   - clean env (`PATH` stripped of relative and in-repo entries, `HOME` = repo root): tool config hooks such as
 *     `RIPGREP_CONFIG_PATH` can never reach the child; caller `env` overrides are not forwarded (counted);
 *   - timeout and output ceilings come from `core/budgets/run-safety-budgets-shell.ts`; inline overflow returns
 *     head/tail + `totalBytes` (`sandbox.repo_shell.truncated`), the spill ceiling kills the pipeline
 *     (`sandbox.repo_shell.spill_truncated`);
 *   - run-scoped disposal: one `AbortController` kills every in-flight child on `dispose()`; a disposed shell refuses.
 */
import { spawn, type ChildProcess } from 'node:child_process'
import { globSync, realpathSync, statSync } from 'node:fs'
import { delimiter, dirname, resolve, sep } from 'node:path'
import type { Readable, Writable } from 'node:stream'
import {
  DEFAULT_SHELL_INLINE_BYTES,
  DEFAULT_SHELL_TIMEOUT_MS,
  MAX_SHELL_COMMAND_BYTES,
  MAX_SHELL_SPILL_BYTES,
  MAX_SHELL_TIMEOUT_MS,
  MIN_SHELL_TIMEOUT_MS,
} from '../core/budgets/run-safety-budgets-shell.ts'
import type {
  RuntimeSandboxExecRequest,
  RuntimeSandboxExecResult,
  RuntimeSandboxPort,
} from '../core/ports/kovo-scan-runtime.ts'
import type { RuntimeSandboxBinding } from './kovo-scan-runtime-sandbox.ts'

// ---- tokenizer ----

type Token =
  | { readonly kind: 'word'; readonly text: string; readonly glob: boolean }
  | { readonly kind: 'op'; readonly op: '|' | '&&' | ';' }
  | { readonly kind: 'redir'; readonly redir: 'err-null' | 'err-out' }

class Refusal extends Error {}
const refuse = (why: string): never => {
  throw new Refusal(why)
}

const GLOB_CHARS = new Set(['*', '?', '['])
const META_REFUSED = new Set(['$', '`', '(', ')', '<', '&', '|', '>'])

function tokenize(command: string): Token[] {
  const out: Token[] = []
  let buf = ''
  let inWord = false
  let glob = false
  const flush = () => {
    if (inWord) out.push({ kind: 'word', text: buf, glob })
    buf = ''
    inWord = false
    glob = false
  }
  for (let i = 0; i < command.length; i++) {
    const c = command[i]!
    if (c === "'") {
      const end = command.indexOf("'", i + 1)
      if (end < 0) refuse('unterminated single quote')
      buf += command.slice(i + 1, end)
      inWord = true
      i = end
    } else if (c === '"') {
      inWord = true
      for (i++; ; i++) {
        if (i >= command.length) refuse('unterminated double quote')
        const d = command[i]!
        if (d === '"') break
        if (d === '$' || d === '`') refuse('expansion inside double quotes is not supported')
        if (d === '\\' && i + 1 < command.length && '"\\$`'.includes(command[i + 1]!))
          buf += command[++i]
        else buf += d
      }
    } else if (c === '\\') {
      if (i + 1 >= command.length) refuse('trailing backslash')
      const n = command[++i]!
      if (n !== '\n') {
        buf += n
        inWord = true
      }
    } else if (c === ' ' || c === '\t') {
      flush()
    } else if (c === '\n' || c === ';') {
      flush()
      out.push({ kind: 'op', op: ';' })
    } else if (c === '#' && !inWord) {
      const nl = command.indexOf('\n', i)
      if (nl < 0) break
      i = nl - 1
    } else if (c === '|' && command[i + 1] !== '|') {
      flush()
      out.push({ kind: 'op', op: '|' })
    } else if (c === '&' && command[i + 1] === '&') {
      flush()
      out.push({ kind: 'op', op: '&&' })
      i++
    } else if (c === '>' && inWord && buf === '2' && !glob) {
      const rest = command.slice(i + 1)
      const m = /^\s*(\/dev\/null|&1)(?=$|[\s;|&])/.exec(rest)
      if (!m) refuse('only 2>/dev/null and 2>&1 redirections are supported')
      buf = ''
      inWord = false
      out.push({ kind: 'redir', redir: m![1] === '&1' ? 'err-out' : 'err-null' })
      i += m![0].length
    } else if (META_REFUSED.has(c)) {
      refuse(
        `shell operator '${c}' is not supported (no redirection, substitution, subshells, || or &)`,
      )
    } else {
      if (GLOB_CHARS.has(c)) glob = true
      buf += c
      inWord = true
    }
  }
  flush()
  return out
}

// ---- path jail ----

interface Jail {
  readonly root: string
}

function realOrAncestor(abs: string): string {
  let cur = abs
  const tail: string[] = []
  for (;;) {
    try {
      return resolve(realpathSync(cur), ...tail.reverse())
    } catch (err) {
      if (
        (err as NodeJS.ErrnoException).code !== 'ENOENT' &&
        (err as NodeJS.ErrnoException).code !== 'ENOTDIR'
      ) {
        throw err
      }
      const parent = dirname(cur)
      if (parent === cur) return abs
      tail.push(cur.slice(parent.length + (parent.endsWith(sep) ? 0 : 1)))
      cur = parent
    }
  }
}

function within(jail: Jail, real: string): boolean {
  return real === jail.root || real.startsWith(jail.root + sep)
}

function checkPath(jail: Jail, cwd: string, p: string): string {
  if (!within(jail, realOrAncestor(resolve(cwd, p))))
    refuse(`path '${p}' resolves outside the repository`)
  return p
}

function expandPathOperand(jail: Jail, cwd: string, w: Token & { kind: 'word' }): string[] {
  if (!w.glob) return [checkPath(jail, cwd, w.text)]
  const hits = globSync(w.text, { cwd }).sort()
  return hits.length === 0 ? [checkPath(jail, cwd, w.text)] : hits.map(h => checkPath(jail, cwd, h))
}

// ---- per-tool option allowlists ----

type Word = Token & { kind: 'word' }

interface ToolSpec {
  readonly flags: ReadonlySet<string>
  readonly valued?: ReadonlySet<string>
  readonly pathValued?: ReadonlySet<string>
  /** Value is the search pattern (`-e`): no positional pattern follows. */
  readonly patternValued?: ReadonlySet<string>
  /** First positional is the pattern (grep / rg) unless a `patternValued` option or `noPatternFlags` flag is set. */
  readonly patternFirst?: boolean
  readonly noPatternFlags?: ReadonlySet<string>
  /** `paths`: jail-checked file operands; `free`: unchecked text (echo); `none`: operands refused. */
  readonly operands: 'paths' | 'free' | 'none'
  /** `head -20` / `grep -5` numeric shorthand. */
  readonly numericShorthand?: boolean
  /** Pattern-language validator for the first positional (sed scripts). */
  readonly script?: (s: string) => boolean
}

const set = (s: string): ReadonlySet<string> => new Set(s.split(' '))
const shorts = (letters: string): string => [...letters].map(c => `-${c}`).join(' ')

/** `sed` stays a printer: line / `$` / `/re/` addresses with `p`, `=`, or `Nq` only (no `s`, `w`, `e`, `r`). */
const SED_CMD_RE =
  /^(?:(?:\d+|\$|\/(?:[^/\\\n]|\\.)*\/)(?:,(?:\d+|\$|\/(?:[^/\\\n]|\\.)*\/|\+\d+))?)?\s*(?:p|=)$|^\d+q$/
const sedScriptOk = (s: string): boolean =>
  s
    .split(/[;\n]/)
    .map(x => x.trim())
    .filter(Boolean)
    .every(x => SED_CMD_RE.test(x))

const GREP_SPEC: ToolSpec = {
  flags: set(
    `${shorts('rinlLcvwxEFGPohHsqIabZzTU')} --recursive --ignore-case --line-number --files-with-matches ` +
      '--files-without-match --count --invert-match --word-regexp --line-regexp --extended-regexp --fixed-strings ' +
      '--perl-regexp --only-matching --no-filename --with-filename --no-messages --quiet --silent --text --null ' +
      '--null-data --initial-tab --line-buffered --byte-offset',
  ),
  valued: set(
    '-e -f -A -B -C -m --regexp --file --after-context --before-context --context --max-count --include --exclude ' +
      '--exclude-dir --color --colour --label --binary-files',
  ),
  pathValued: set('-f --file'),
  patternValued: set('-e -f --regexp --file'),
  patternFirst: true,
  operands: 'paths',
  numericShorthand: true,
}

const RG_SPEC: ToolSpec = {
  flags: set(
    `${shorts('iSsnNlcvwxFPoHIu.U0qabp')} --ignore-case --smart-case --case-sensitive --line-number ` +
      '--no-line-number --files-with-matches --files-without-match --count --count-matches --invert-match ' +
      '--word-regexp --line-regexp --fixed-strings --pcre2 --only-matching --with-filename --no-filename ' +
      '--no-heading --heading --hidden --unrestricted --no-ignore --no-ignore-vcs --multiline --multiline-dotall ' +
      '--files --type-list --null --column --vimgrep --trim --quiet --stats --json --text --no-messages ' +
      '--byte-offset --pretty --no-config',
  ),
  valued: set(
    '-e -f -g -t -T -A -B -C -m -M -d -r -E --regexp --file --glob --iglob --type --type-not --after-context ' +
      '--before-context --context --max-count --max-columns --max-depth --maxdepth --sort --sortr --color ' +
      '--replace --max-filesize --encoding --type-add',
  ),
  pathValued: set('-f --file'),
  patternValued: set('-e -f --regexp --file'),
  patternFirst: true,
  noPatternFlags: set('--files --type-list'),
  operands: 'paths',
}

const SPECS: Readonly<Record<string, ToolSpec>> = {
  grep: GREP_SPEC,
  egrep: GREP_SPEC,
  fgrep: GREP_SPEC,
  rg: RG_SPEC,
  ls: {
    flags: set(
      `${shorts('aAlhR1trSdFpisGngoUXvxmCQN')} --all --almost-all --human-readable --recursive --classify ` +
        '--directory --size --inode --reverse',
    ),
    valued: set('-I --ignore --color --sort --time-style'),
    operands: 'paths',
  },
  cat: {
    flags: set(`${shorts('nbsAETvet')} --number --number-nonblank --squeeze-blank`),
    operands: 'paths',
  },
  head: {
    flags: set('-q -v --quiet --silent --verbose'),
    valued: set('-n -c --lines --bytes'),
    operands: 'paths',
    numericShorthand: true,
  },
  tail: {
    flags: set('-q -v --quiet --silent --verbose'),
    valued: set('-n -c --lines --bytes'),
    operands: 'paths',
    numericShorthand: true,
  },
  wc: {
    flags: set(`${shorts('lwcmL')} --lines --words --bytes --chars --max-line-length`),
    operands: 'paths',
  },
  sed: {
    flags: set('-n -E -r -s -u --quiet --silent --regexp-extended --separate'),
    valued: set('-e --expression'),
    patternValued: set('-e --expression'),
    patternFirst: true,
    script: sedScriptOk,
    operands: 'paths',
  },
  sort: {
    flags: set(
      `${shorts('unrfVhsbd')} --unique --numeric-sort --reverse --ignore-case --version-sort`,
    ),
    valued: set('-k -t --key --field-separator'),
    operands: 'paths',
  },
  uniq: {
    flags: set(`${shorts('cdui')} --count --repeated --unique --ignore-case`),
    operands: 'none',
  },
  cut: {
    flags: set('-s --only-delimited'),
    valued: set('-d -f -c -b --delimiter --fields'),
    operands: 'paths',
  },
  echo: { flags: set('-n -e -E'), operands: 'free' },
}

/** `find` predicates (arity) — no `-exec*`, `-ok*`, `-delete`, `-fprint*`, `-fls`, `-L`, `-H`, `-follow`. */
const FIND_PREDICATES: Readonly<Record<string, 0 | 1>> = Object.fromEntries([
  ...'-print -print0 -empty -prune -not -o -a -and -or -true -false -readable -depth -xdev -nowarn ! ( ) -P'
    .split(' ')
    .map(p => [p, 0] as const),
  ...(
    '-name -iname -path -ipath -wholename -iwholename -regex -iregex -regextype -type -maxdepth -mindepth -size ' +
    '-mtime -mmin -newer -perm -printf -links'
  )
    .split(' ')
    .map(p => [p, 1] as const),
])

function resolveFind(jail: Jail, cwd: string, args: readonly Word[]): string[] {
  const argv: string[] = []
  let i = 0
  for (; i < args.length; i++) {
    const t = args[i]!.text
    if (t === '-P') argv.push(t)
    else if (t.startsWith('-') || t === '!' || t === '(' || t === ')') break
    else argv.push(...expandPathOperand(jail, cwd, args[i]!))
  }
  for (; i < args.length; i++) {
    const t = args[i]!.text
    const arity = FIND_PREDICATES[t]
    if (arity === undefined) refuse(`find predicate '${t}' is not allowed (read-only search only)`)
    argv.push(t)
    if (arity === 1) {
      const v = args[++i]
      if (v === undefined) refuse(`find ${t} needs a value`)
      argv.push(t === '-newer' ? checkPath(jail, cwd, v!.text) : v!.text)
    }
  }
  return argv
}

function resolveTool(
  spec: ToolSpec,
  cmd: string,
  jail: Jail,
  cwd: string,
  args: readonly Word[],
): string[] {
  const argv: string[] = []
  let patternSet = false
  let noPattern = false
  let endOpts = false
  const operands: Word[] = []
  const takeValue = (name: string, inline: string | undefined, next: () => Word | undefined) => {
    const value = inline ?? next()?.text
    if (value === undefined) refuse(`${cmd} ${name} needs a value`)
    if (spec.pathValued?.has(name)) checkPath(jail, cwd, value!)
    if (spec.patternValued?.has(name)) {
      patternSet = true
      if (spec.script && !spec.script(value!))
        refuse(`${cmd} script '${value}' is not a read-only print script`)
    }
    return value!
  }
  for (let i = 0; i < args.length; i++) {
    const w = args[i]!
    const t = w.text
    const next = () => args[++i]
    if (endOpts || !t.startsWith('-') || t === '-') {
      operands.push(w)
      continue
    }
    if (t === '--') {
      endOpts = true
      argv.push(t)
      continue
    }
    if (spec.numericShorthand && /^-\d+$/.test(t)) {
      argv.push(t)
      continue
    }
    if (t.startsWith('--')) {
      const eq = t.indexOf('=')
      const name = eq < 0 ? t : t.slice(0, eq)
      if (spec.flags.has(name) && eq < 0) {
        if (spec.noPatternFlags?.has(name)) noPattern = true
        argv.push(t)
      } else if (spec.valued?.has(name)) {
        argv.push(name, takeValue(name, eq < 0 ? undefined : t.slice(eq + 1), next))
      } else refuse(`${cmd} option '${name}' is not allowed in the read-only repo shell`)
      continue
    }
    for (let j = 1; j < t.length; j++) {
      const name = `-${t[j]}`
      if (spec.flags.has(name)) {
        argv.push(name)
      } else if (spec.valued?.has(name)) {
        const inline = j + 1 < t.length ? t.slice(j + 1) : undefined
        argv.push(name, takeValue(name, inline, next))
        break
      } else refuse(`${cmd} option '${name}' is not allowed in the read-only repo shell`)
    }
  }
  let rest = operands
  if (spec.patternFirst && !patternSet && !noPattern) {
    const pattern = operands[0]
    if (pattern === undefined) refuse(`${cmd}: missing ${spec.script ? 'script' : 'pattern'}`)
    if (spec.script && !spec.script(pattern!.text)) {
      refuse(`${cmd} script '${pattern!.text}' is not a read-only print script (use sed -n 'A,Bp')`)
    }
    argv.push(pattern!.text)
    rest = operands.slice(1)
  }
  if (spec.operands === 'none' && rest.length > 0)
    refuse(`${cmd} takes no file operands here (stdin only)`)
  for (const w of rest)
    argv.push(...(spec.operands === 'free' ? [w.text] : expandPathOperand(jail, cwd, w)))
  return argv
}

// ---- plan ----

interface Stage {
  readonly cmd: string
  readonly argv: readonly string[]
  readonly stderr: 'collect' | 'null' | 'merge'
}
interface Segment {
  readonly connector: '&&' | ';'
  readonly cwd: string
  readonly stages: readonly Stage[]
}

const ALLOWED = [...Object.keys(SPECS), 'find', 'cd'].sort().join(', ')

function plan(jail: Jail, command: string, startCwd: string): Segment[] {
  const tokens = tokenize(command)
  const segments: Segment[] = []
  let cwd = startCwd
  let connector = ';' as '&&' | ';'
  let pipeline: Stage[] = []
  let words: Word[] = []
  let stderr: Stage['stderr'] = 'collect'
  const endStage = () => {
    if (words.length === 0) refuse('empty command in pipeline or sequence')
    const [head, ...args] = words
    const cmd = head!.text
    if (cmd === 'cd') {
      if (pipeline.length > 0 || args.length > 1)
        refuse('cd takes one directory and cannot be piped')
      const target = resolve(cwd, args[0]?.text ?? jail.root)
      checkPath(jail, cwd, args[0]?.text ?? jail.root)
      if (!statSync(target, { throwIfNoEntry: false })?.isDirectory())
        refuse(`cd: '${args[0]?.text}' is not a directory`)
      cwd = target
    } else {
      const spec = SPECS[cmd]
      if (cmd !== 'find' && spec === undefined)
        refuse(`'${cmd}' is not available (read-only repo shell: ${ALLOWED})`)
      const argv = spec ? resolveTool(spec, cmd, jail, cwd, args) : resolveFind(jail, cwd, args)
      pipeline.push({ cmd, argv, stderr })
    }
    words = []
    stderr = 'collect'
  }
  const endSegment = (next: '&&' | ';') => {
    endStage()
    if (pipeline.length > 0) segments.push({ connector, cwd, stages: pipeline })
    pipeline = []
    connector = next
  }
  for (const t of tokens) {
    if (t.kind === 'word') words.push(t)
    else if (t.kind === 'redir') stderr = t.redir === 'err-null' ? 'null' : 'merge'
    else if (t.op === '|') endStage()
    else if (words.length === 0 && pipeline.length === 0 && t.op === ';') continue
    else endSegment(t.op)
  }
  if (words.length > 0 || pipeline.length > 0) endSegment(';')
  else if (connector === '&&') refuse('dangling &&')
  return segments
}

// ---- execution ----

class OutputCollector {
  private readonly stdout: Buffer[] = []
  private readonly stderr: Buffer[] = []
  private readonly half = Math.floor(DEFAULT_SHELL_INLINE_BYTES / 2)
  private head: Buffer[] = []
  private headBytes = 0
  private tail: Buffer = Buffer.alloc(0)
  total = 0
  private readonly onSpillCeiling: () => void
  constructor(onSpillCeiling: () => void) {
    this.onSpillCeiling = onSpillCeiling
  }
  get truncated(): boolean {
    return this.total > DEFAULT_SHELL_INLINE_BYTES
  }
  push(stream: 'stdout' | 'stderr', chunk: Buffer): void {
    this.total += chunk.byteLength
    if (!this.truncated) (stream === 'stdout' ? this.stdout : this.stderr).push(chunk)
    if (this.headBytes < this.half) {
      const take = chunk.subarray(0, this.half - this.headBytes)
      this.head.push(take)
      this.headBytes += take.byteLength
    }
    const joined = Buffer.concat([this.tail, chunk])
    this.tail = joined.subarray(Math.max(0, joined.byteLength - this.half))
    if (this.total > MAX_SHELL_SPILL_BYTES) this.onSpillCeiling()
  }
  result(): Pick<
    RuntimeSandboxExecResult,
    'stdout' | 'stderr' | 'totalBytes' | 'truncated' | 'head' | 'tail'
  > {
    if (!this.truncated) {
      return {
        stdout: Buffer.concat(this.stdout).toString('utf8'),
        stderr: Buffer.concat(this.stderr).toString('utf8'),
        totalBytes: this.total,
        truncated: false,
      }
    }
    return {
      stdout: '',
      stderr: '',
      totalBytes: this.total,
      truncated: true,
      head: Buffer.concat(this.head).toString('utf8'),
      tail: this.tail.toString('utf8'),
    }
  }
}

/** Fixed system tool dirs: the host `PATH` (user bins, relative entries) never reaches a repo-shell child. */
const REPO_SHELL_PATH = ['/usr/local/bin', '/usr/bin', '/bin', '/opt/homebrew/bin'].join(delimiter)

function cleanEnv(root: string): NodeJS.ProcessEnv {
  return { PATH: REPO_SHELL_PATH, HOME: root, LC_ALL: 'C.UTF-8' }
}

const ignoreEpipe = (s: Writable | Readable | null, collector: OutputCollector) =>
  s?.on('error', (err: NodeJS.ErrnoException) => {
    // A downstream stage that exits early (`| head`) closes its stdin: EPIPE is the normal pipeline contract.
    if (err.code !== 'EPIPE')
      collector.push('stderr', Buffer.from(`kovo-repo-shell: stream error ${err.code}\n`))
  })

async function runPipeline(
  seg: Segment,
  env: NodeJS.ProcessEnv,
  collector: OutputCollector,
  live: Set<ChildProcess>,
): Promise<{ exitCode: number; signal: string | null }> {
  const procs: ChildProcess[] = []
  /** Per stage: its stderr when `2>&1` routes it into the next stage's stdin. */
  const mergedErr: (Readable | undefined)[] = []
  const exits: Promise<{ exitCode: number; signal: string | null }>[] = []
  for (const [idx, st] of seg.stages.entries()) {
    const last = idx === seg.stages.length - 1
    const child = spawn(st.cmd, [...st.argv], {
      cwd: seg.cwd,
      env,
      stdio: [idx === 0 ? 'ignore' : 'pipe', 'pipe', st.stderr === 'null' ? 'ignore' : 'pipe'],
      shell: false,
    })
    live.add(child)
    ignoreEpipe(child.stdin, collector)
    ignoreEpipe(child.stdout, collector)
    if (idx > 0 && child.stdin) {
      const sources = [procs[idx - 1]!.stdout, mergedErr[idx - 1]].filter(
        (s): s is Readable => s != null,
      )
      let open = sources.length
      for (const s of sources) {
        s.pipe(child.stdin, { end: false })
        s.once('end', () => {
          if (--open === 0) child.stdin?.end()
        })
      }
      if (open === 0) child.stdin.end()
    }
    const mergeIntoNext = st.stderr === 'merge' && !last
    mergedErr.push(mergeIntoNext ? (child.stderr ?? undefined) : undefined)
    if (!mergeIntoNext) {
      const into = st.stderr === 'merge' ? 'stdout' : 'stderr'
      child.stderr?.on('data', (c: Buffer) => collector.push(into, c))
    }
    if (last) child.stdout?.on('data', (c: Buffer) => collector.push('stdout', c))
    procs.push(child)
    exits.push(
      new Promise(done => {
        let settled = false
        child.once('error', (err: NodeJS.ErrnoException) => {
          if (settled) return
          settled = true
          live.delete(child)
          const msg =
            err.code === 'ENOENT'
              ? `bash: ${st.cmd}: command not found\n`
              : `${st.cmd}: ${err.code}\n`
          collector.push('stderr', Buffer.from(msg))
          done({ exitCode: err.code === 'ENOENT' ? 127 : 126, signal: null })
        })
        child.once('close', (code, signal) => {
          if (settled) return
          settled = true
          live.delete(child)
          done({ exitCode: code ?? 128, signal })
        })
      }),
    )
  }
  const results = await Promise.all(exits)
  return results[results.length - 1]!
}

/** Read-only repo-rooted `sandbox.execBash` binding (see module header); the root is realpath-resolved on first use. */
export function createRuntimeRepoShellBinding(
  repoDir: string,
  bump: (name: string, delta?: number) => void,
): RuntimeSandboxBinding {
  // Resolved on first use (construction never fails on a staged-later checkout); an unreadable root throws.
  let resolved: { readonly jail: Jail; readonly env: NodeJS.ProcessEnv } | null = null
  const resolveRoot = () => {
    if (resolved) return resolved
    const root = realOrAncestor(resolve(repoDir))
    if (!statSync(root, { throwIfNoEntry: false })?.isDirectory()) {
      throw new Error('KovoScanRuntime repo shell: repository root is not readable.')
    }
    return (resolved = { jail: { root }, env: cleanEnv(root) })
  }
  const controller = new AbortController()
  const live = new Set<ChildProcess>()
  const killAll = () => {
    for (const c of live) c.kill('SIGKILL')
  }
  controller.signal.addEventListener('abort', killAll, { once: true })
  const refusal = (why: string): RuntimeSandboxExecResult => {
    bump('sandbox.repo_shell.refused')
    return {
      exitCode: 126,
      stdout: '',
      stderr: `kovo-repo-shell: ${why}\n`,
      timedOut: false,
      durationMs: 0,
      signal: null,
    }
  }
  const sandbox: RuntimeSandboxPort = {
    async execBash(req: RuntimeSandboxExecRequest): Promise<RuntimeSandboxExecResult> {
      if (controller.signal.aborted) throw new Error('KovoScanRuntime sandbox is disposed.')
      bump('sandbox.repo_shell.calls')
      if (req.env !== undefined && Object.keys(req.env).length > 0)
        bump('sandbox.repo_shell.env_not_forwarded')
      if (Buffer.byteLength(req.command, 'utf8') > MAX_SHELL_COMMAND_BYTES) {
        return refusal('command exceeds the shell command byte ceiling')
      }
      const { jail, env } = resolveRoot()
      const root = jail.root
      let segments: Segment[]
      try {
        const start = req.cwd === undefined ? root : resolve(root, req.cwd)
        checkPath(jail, root, start)
        segments = plan(jail, req.command, start)
      } catch (err) {
        if (err instanceof Refusal) return refusal(err.message)
        throw err
      }
      const timeoutMs = Math.min(
        MAX_SHELL_TIMEOUT_MS,
        Math.max(MIN_SHELL_TIMEOUT_MS, req.timeoutMs ?? DEFAULT_SHELL_TIMEOUT_MS),
      )
      let timedOut = false
      let spillTruncated = false
      const collector = new OutputCollector(() => {
        if (spillTruncated) return
        spillTruncated = true
        killAll()
      })
      const startedMs = Date.now()
      const timer = setTimeout(() => {
        timedOut = true
        killAll()
      }, timeoutMs)
      let last = { exitCode: 0, signal: null as string | null }
      try {
        for (const seg of segments) {
          if (timedOut || spillTruncated || controller.signal.aborted) break
          if (seg.connector === '&&' && last.exitCode !== 0) continue
          last = await runPipeline(seg, env, collector, live)
        }
      } finally {
        clearTimeout(timer)
      }
      if (timedOut) bump('sandbox.repo_shell.timed_out')
      if (collector.truncated) bump('sandbox.repo_shell.truncated')
      if (spillTruncated) bump('sandbox.repo_shell.spill_truncated')
      return {
        exitCode: timedOut ? 124 : last.exitCode,
        ...collector.result(),
        timedOut,
        durationMs: Date.now() - startedMs,
        signal: last.signal,
        ...(spillTruncated ? { spillTruncated: true } : {}),
      }
    },
  }
  return {
    fields: { sandbox },
    dispose: () => controller.abort(new Error('KovoScanRuntime disposed.')),
  }
}
