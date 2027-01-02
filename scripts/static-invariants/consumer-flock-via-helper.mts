/**
 * Every consumer-flock acquire goes through scripts/lib/merge-train-consumer-flock.mts (failure class, three QA cycles:
 * 3c8bd24846, be12e5de59, then the direct `--once --branches` pass): a consumer that takes `merge-queue.lock` with a
 * raw `acquireQueueLock` never reads `fast-lane-wait.json`, so it races a waiting operator `--fast-lane` at every
 * boundary. Parser-only over the whole scripts/ tree (the helper and this rule excepted), no allowlist:
 *
 *   lock name     the `merge-queue.lock` file name is spelled in a string only by the helper (`consumerFlockPath`).
 *   raw acquire   an `acquireQueueLock(path, …)` call whose path is the consumer lock: it contains
 *                 `consumerFlockPath(` (or the file name), or ends in a name some scripts/ file binds to such a path,
 *                 directly or through an alias (`queueLock: consumerFlockPath(dir)` -> `lockPath: p.queueLock`).
 *   injected      `acquireQueueLock` handed on as a value (`{ acquireQueueLock }`, `acquire: acquireQueueLock`,
 *                 `(deps.acquireLock || acquireQueueLock)(…)`, a call argument): an injected acquirer escapes the yield.
 *   shell flock   fourth cycle (merge-stream.sh `acquire_queue_lock` took the flock with a blocking `flock -w`): every
 *                 `.sh` under scripts/ goes through the helper's CLI (`hold`). Over its comment-stripped logical
 *                 commands (quotes, `$(…)` and `\` continuations joined), a shell file never spells the lock file
 *                 name, and no command running `flock` expands a variable bound to the consumer lock path (the name,
 *                 the helper's `path` output, or an alias of either) or an fd opened on one (`exec {fd}>>"$lock"`).
 */
import ts from 'typescript-v6'
import { unwrapExpression } from '../lib/ts-unwrap-expression.mts'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'

const HELPER = 'scripts/lib/merge-train-consumer-flock.mts'
const SELF = 'scripts/static-invariants/consumer-flock-via-helper.mts'
const LOCK_NAME = 'merge-queue.lock'
const PATH_FN = 'consumerFlockPath'
const ACQUIRE = 'acquireQueueLock'
const SCRIPT_FILE = /\.(mjs|mts|js|ts)$/
const DECL_FILE = /\.d\.m?ts$/
const SHELL_FILE = /\.sh$/
const HELPER_BASE = 'merge-train-consumer-flock.mts'
const FLOCK_CMD = /(?:^|[\s;&|({'"`])flock\s/
const ASSIGN = /^([A-Za-z_]\w*)=/
const FD_REDIRECT = /\{([A-Za-z_]\w*)\}>>?/g
const PATH_SUBCOMMAND = /\spath\s/
const HEREDOC = /(?<!<)<<(?!<)-?\s*['"]?([A-Za-z_]\w*)['"]?/g
const SPACE = /\s/
const VAR_CHAR = /\w/

const lastName = (n: ts.Node): string => {
  const e = ts.isExpression(n) ? unwrapExpression(n) : n
  if (ts.isIdentifier(e)) return e.text
  if (ts.isPropertyAccessExpression(e)) return e.name.text
  return ''
}

const mentionsLock = (text: string): boolean =>
  text.includes(`${PATH_FN}(`) || text.includes(LOCK_NAME)

/** `[name, initializer]` of every variable / property / assignment binding in `sf`. */
function bindings(sf: ts.SourceFile): [string, ts.Expression][] {
  const out: [string, ts.Expression][] = []
  const visit = (n: ts.Node): void => {
    if (ts.isVariableDeclaration(n) && n.initializer && ts.isIdentifier(n.name))
      out.push([n.name.text, n.initializer])
    else if (ts.isPropertyAssignment(n) && lastName(n.name))
      out.push([lastName(n.name), n.initializer])
    else if (ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.EqualsToken)
      if (lastName(n.left)) out.push([lastName(n.left), n.right])
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

/** Names bound (in any file) to the consumer lock path, closed over direct aliases. */
function consumerLockNames(files: readonly ts.SourceFile[]): Set<string> {
  const all = files.flatMap(sf => bindings(sf).map(([name, init]) => ({ sf, name, init })))
  const names = new Set<string>()
  for (let grew = true; grew;) {
    grew = false
    for (const b of all) {
      if (names.has(b.name)) continue
      if (mentionsLock(b.init.getText(b.sf)) || names.has(lastName(b.init))) {
        names.add(b.name)
        grew = true
      }
    }
  }
  return names
}

/** Is `id` (an `acquireQueueLock` reference) handed on as a value rather than called or declared? */
function injected(id: ts.Identifier): boolean {
  const p = id.parent
  if (ts.isShorthandPropertyAssignment(p)) return true
  if (ts.isPropertyAssignment(p)) return p.initializer === id
  if (ts.isBinaryExpression(p)) return p.left !== id
  if (ts.isConditionalExpression(p)) return p.condition !== id
  if (ts.isCallExpression(p) || ts.isNewExpression(p)) return p.expression !== id
  return false
}

const at = (sf: ts.SourceFile, n: ts.Node): string =>
  `${sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1}: ${n.getText(sf).split('\n')[0]}`

/** Violations of the rule over `files` (repo-relative path -> parsed file). */
export function rawConsumerFlockAcquires(files: ReadonlyMap<string, ts.SourceFile>): string[] {
  const names = consumerLockNames([...files.values()])
  const out: string[] = []
  for (const [rel, sf] of files) {
    const visit = (n: ts.Node): void => {
      if (
        (ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n) || ts.isTemplateHead(n)) &&
        n.text.includes(LOCK_NAME)
      )
        out.push(`${rel}:${at(sf, n)} (spell the consumer lock via ${PATH_FN} in ${HELPER})`)
      if (ts.isIdentifier(n) && n.text === ACQUIRE) {
        const call = n.parent
        if (ts.isCallExpression(call) && call.expression === n && call.arguments.length > 0) {
          const arg = call.arguments[0]
          if (mentionsLock(arg.getText(sf)) || names.has(lastName(arg)))
            out.push(`${rel}:${at(sf, call)} (acquire the consumer flock via ${HELPER})`)
        } else if (injected(n))
          out.push(`${rel}:${at(sf, n.parent)} (an injected ${ACQUIRE} bypasses ${HELPER})`)
      }
      ts.forEachChild(n, visit)
    }
    visit(sf)
  }
  return out
}

/** Comment-stripped logical commands of a shell file: a newline splits only outside quotes, `$(…)` and `\` joins. */
function shellCommands(src: string): string[] {
  const out: string[] = []
  let cur = ''
  let quote = ''
  let depth = 0
  for (let i = 0; i < src.length; i++) {
    const c = src[i]
    if (quote === "'") {
      cur += c
      if (c === "'") quote = ''
    } else if (c === '\\') {
      cur += src[i + 1] === '\n' ? ' ' : c + (src[i + 1] ?? '')
      i++
    } else if (quote === '"') {
      cur += c
      if (c === '"') quote = ''
    } else if (c === '#' && (cur === '' || SPACE.test(cur[cur.length - 1]))) {
      while (i + 1 < src.length && src[i + 1] !== '\n') i++
    } else if (c === '\n' && depth === 0) {
      // A heredoc body is opaque text joined to its command (an apostrophe in it opens no quote).
      for (const [, delim] of cur.matchAll(HEREDOC)) {
        while (i < src.length) {
          const nl = src.indexOf('\n', i + 1)
          const stop = nl < 0 ? src.length : nl
          const text = src.slice(i + 1, stop)
          i = stop
          if (text.trim() === delim) break
          cur += `\n${text}`
        }
      }
      if (cur.trim()) out.push(cur.trim())
      cur = ''
    } else {
      if (c === '"' || c === "'") quote = c
      else if (c === '(' && cur.endsWith('$')) depth++
      else if (c === ')' && depth > 0) depth--
      cur += c
    }
  }
  if (cur.trim()) out.push(cur.trim())
  return out
}

/** Shell words of one logical command (quoted runs and `$(…)` kept whole). */
function shellWords(cmd: string): string[] {
  const words: string[] = []
  let cur = ''
  let quote = ''
  let depth = 0
  for (const c of cmd) {
    if (quote) {
      if (c === quote) quote = ''
      cur += c
    } else if (SPACE.test(c) && depth === 0) {
      if (cur) words.push(cur)
      cur = ''
    } else {
      if (c === '"' || c === "'") quote = c
      else if (c === '(' && cur.endsWith('$')) depth++
      else if (c === ')' && depth > 0) depth--
      cur += c
    }
  }
  if (cur) words.push(cur)
  return words
}

/** Does `text` expand shell variable `name` (`$name`, `${name}`, `${name:-…}`), not a longer name? */
function expands(text: string, name: string): boolean {
  for (const lead of [`$${name}`, `\${${name}`])
    for (let i = text.indexOf(lead); i >= 0; i = text.indexOf(lead, i + 1))
      if (!VAR_CHAR.test(text[i + lead.length] ?? '')) return true
  return false
}

const expandsAny = (text: string, names: ReadonlySet<string>): boolean =>
  [...names].some(n => expands(text, n))

/** Variables of a shell file bound to the consumer lock path, closed over aliases. */
function shellLockVars(cmds: readonly string[]): Set<string> {
  const assigns = cmds.flatMap(cmd =>
    shellWords(cmd).flatMap(w => {
      const m = ASSIGN.exec(w)
      return m ? [{ name: m[1], value: w.slice(m[0].length) }] : []
    }),
  )
  const helperVars = new Set<string>()
  const lockVars = new Set<string>()
  for (let grew = true; grew;) {
    grew = false
    for (const { name, value } of assigns) {
      const viaHelper = value.includes(HELPER_BASE) || expandsAny(value, helperVars)
      if (viaHelper && !helperVars.has(name)) {
        helperVars.add(name)
        grew = true
      }
      const lockPath =
        value.includes(LOCK_NAME) ||
        (viaHelper && PATH_SUBCOMMAND.test(value)) ||
        expandsAny(value, lockVars)
      if (lockPath && !lockVars.has(name)) {
        lockVars.add(name)
        grew = true
      }
    }
  }
  return lockVars
}

/** Violations of the shell rule in one `.sh` file (repo-relative `rel`, text `src`). */
function rawShellConsumerFlocks(rel: string, src: string): string[] {
  const cmds = shellCommands(src)
  const lockVars = shellLockVars(cmds)
  const lockFds = new Set<string>()
  for (const cmd of cmds)
    for (const m of cmd.matchAll(FD_REDIRECT)) {
      const target = shellWords(cmd.slice(m.index + m[0].length))[0] ?? ''
      if (target.includes(LOCK_NAME) || expandsAny(target, lockVars)) lockFds.add(m[1])
    }
  const out: string[] = []
  for (const cmd of cmds) {
    const head = cmd.split('\n')[0]
    if (cmd.includes(LOCK_NAME))
      out.push(
        `${rel}: ${head} (spell the consumer lock via ${PATH_FN} in ${HELPER}, never in shell)`,
      )
    else if (FLOCK_CMD.test(cmd) && (expandsAny(cmd, lockVars) || expandsAny(cmd, lockFds)))
      out.push(
        `${rel}: ${head} (take the consumer flock via \`${HELPER} hold\`, never a raw flock)`,
      )
  }
  return out
}

function check(ctx: RepoInvariantContext): string[] {
  const rels = ctx
    .files('scripts')
    .filter(rel => SCRIPT_FILE.test(rel) && !DECL_FILE.test(rel) && rel !== HELPER && rel !== SELF)
  if (!ctx.exists(HELPER)) return [`${HELPER} is missing: the consumer flock has no single acquire`]
  const files = new Map<string, ts.SourceFile>()
  for (const rel of rels) {
    const src = ctx.read(rel)
    if (src.includes(ACQUIRE) || src.includes(PATH_FN) || src.includes(LOCK_NAME))
      files.set(rel, ctx.sourceFile(rel))
  }
  const shells = ctx
    .files('scripts')
    .filter(rel => SHELL_FILE.test(rel))
    .flatMap(rel => rawShellConsumerFlocks(rel, ctx.read(rel)))
  return [...rawConsumerFlockAcquires(files), ...shells]
}

const HELPER_OK = `import { acquireQueueLock } from './merge-train-queue-store.mts'
export const consumerFlockPath = dir => join(dir, 'merge-queue.lock')
export function acquireConsumerFlock(lockPath, redLock) { return acquireQueueLock(lockPath, 0) }
`
const DAEMON_OK = `import { acquireConsumerFlock, consumerFlockPath } from './lib/merge-train-consumer-flock.mts'
import { acquireQueueLock } from './lib/merge-train-queue-store.mts'
const p = { queueLock: consumerFlockPath(dir), redLock: join(dir, 'main-red.lock') }
const rolling = { lockPath: p.queueLock, redLock: p.redLock }
export function redRevertLock() { return acquireConsumerFlock(p.queueLock, p.redLock) }
export function withQueue(file) { return acquireQueueLock(\`\${file}.lock\`, 5) }
`
const QUEUE_OK = `export function acquireQueueLock(lockPath, waitSeconds) { return null }
export function drain(deps) { return consumerFlock.acquireConsumerFlock(deps.lockPath, deps.redLock) }
`

/** merge-stream.sh as it is now: the lock path and the acquire both come from the helper; other flocks are free. */
const STREAM_OK = `#!/usr/bin/env bash
# The consumer flock (merge-queue.lock) is held only by the helper's hold; a comment may name it.
CONSUMER_FLOCK_CLI="\${SCRIPT_DIR}/lib/merge-train-consumer-flock.mts"
acquire_queue_lock() {
  local lock="" lock_wait=""
  if ! lock="$(node "$CONSUMER_FLOCK_CLI" path "$STATE_DIR")"; then return 1; fi
  bash -c 'for f in /dev/fd/*; do :; done; exec node "$@"' \\
    merge-queue-lock "$CONSUMER_FLOCK_CLI" hold "$STATE_DIR" "$$" "$ready" "$timeout" &
  say "waiting for \${lock}"
}
update_ref() {
  exec {lock_fd}>>"$REF_LOCK_FILE"
  flock -w "\${KOVO_REF_LOCK_WAIT_SEC:-10}" "$lock_fd"
  cat <<NOTE
don't parse this
NOTE
}
`
/** The pre-fix acquire (a blocking flock -w in a holder) on the helper's path, plus an fd-opened raw flock. */
const STREAM_RAW = `#!/usr/bin/env bash
CLI="\${SCRIPT_DIR}/lib/merge-train-consumer-flock.mts"
acquire_queue_lock() {
  local lock="" q=""
  lock="$(node "$CLI" path "$STATE_DIR")"
  q="$lock"
  bash -c 'exec {fd}>>"$1" || exit 70
    flock -n "$fd" || { echo waiting >"$4"; flock -w "$2" -E 75 "$fd" || exit 75; }' \\
    merge-queue-lock "$q" "$timeout" "$$" "$ready" &
}
take_direct() {
  exec {qfd}>>"\${lock}"
  flock -w 5 "$qfd"
}
`

export const invariant: RepoInvariant = {
  id: 'consumer-flock-via-helper',
  description:
    'every merge-queue.lock consumer acquire goes through merge-train-consumer-flock.mts (yields to a fast lane)',
  check,
  fixtures: {
    clean: {
      [HELPER]: HELPER_OK,
      'scripts/merge-queue-daemon.mjs': DAEMON_OK,
      'scripts/lib/merge-train-queue-store.mts': QUEUE_OK,
      'scripts/kovo-housekeeping.mts':
        "import { acquireQueueLock } from './lib/merge-train-queue-store.mts'\nacquireQueueLock(join(root, 'housekeeping.lock'), 0)\n",
      'scripts/merge-stream.sh': STREAM_OK,
    },
    violating: {
      [HELPER]: HELPER_OK,
      'scripts/merge-queue-daemon.mjs': `${DAEMON_OK}export function redRevertLockRaw() { return acquireQueueLock(p.queueLock, 0) }
const io = { lockPath: p.queueLock, acquireQueueLock }
const legacy = join(dir, 'merge-queue.lock')
`,
      'scripts/lib/merge-train-queue-store.mts': `${QUEUE_OK}export function drainRaw(deps) { return (deps.acquireLock || acquireQueueLock)(deps.lockPath, 0) }
export function drainDirect(deps) { return acquireQueueLock(deps.lockPath, 0) }
`,
      'scripts/kovo-housekeeping.mts':
        "import { acquireQueueLock } from './lib/merge-train-queue-store.mts'\nacquireQueueLock(join(root, 'housekeeping.lock'), 0)\n",
      'scripts/merge-stream.sh': STREAM_RAW,
      'scripts/lib/hand-land.sh': 'flock -w 60 "$STATE_DIR/merge-queue.lock" true\n',
    },
  },
}
