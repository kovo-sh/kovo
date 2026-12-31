// A command Kovo prints runs only Kovo, whatever text the tested app put into it. On Windows the printed line passes
// three parsers (PowerShell, cmd.exe running kovo.cmd, Node), modelled here from Microsoft's documentation:
//   PowerShell: https://learn.microsoft.com/powershell/module/microsoft.powershell.core/about/about_parsing (a `.cmd` gets
//     the `Legacy` argument passing of 5.1 in every version; "arguments are passed as raw command-line strings to cmd.exe")
//   cmd.exe: https://learn.microsoft.com/windows-server/administration/windows-commands/cmd (`&`, `|`, `<`, `>`, `^` need `^`
//     or quotation marks; %NAME% is replaced, once, quoted or not)
//   Node: https://learn.microsoft.com/cpp/c-language/parsing-c-command-line-arguments
// The POSIX form runs in a real `sh`.
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import test from 'node:test'

import { labCommand } from '../packages/cli/src/lab-repo.mjs'
import { withCrlfWarning } from '../packages/cli/src/line-endings.mjs'
import {
  checkAddFlags,
  checkLoginUrlOrigin,
  readSecret,
  userPromptCommand,
  withPipedBody,
} from '../packages/cli/src/persona-add-input.mjs'
import { coverageFixes, personaCoverage, personaView } from '../packages/cli/src/persona-scan.mjs'
import {
  parseSignInObservation,
  signInObservationFix,
} from '../packages/cli/src/persona-sign-in-observed.mjs'
import { verifyArgs, verifyTarget } from '../packages/cli/src/persona-verify-request.mjs'
import { agentCommand } from '../packages/cli/src/runs.mjs'
import { isLeftOut, kovoCommand, shellQuote } from '../packages/cli/src/user-command.mjs'
import { personaVerifyRequestSchema } from '../src/domain/persona.ts'
import { saveCheckRequest } from '../src/server/boundary/custody/persona-sign-in-check.ts'
import { withCause } from './helpers/sign-in-cause.ts'

const WINDOWS = { platform: 'win32', env: {}, homedir: 'C:\\Users\\a', readTextFile: () => '' }
const LINUX = { platform: 'linux', env: {}, homedir: '/home/a', readTextFile: () => '' }
const PROJECT = '11111111-1111-4111-8111-111111111111'

// --- The three Windows parsers ---

const SINGLE_QUOTE = /['\u2018-\u201b]/
/** Set so that an expansion shows, and would start a command if it were read again. */
const ENV = { PATH: 'C:\\bin"&hostname&"', X: 'x' }

/** The arguments PowerShell reads: bare words and single-quoted strings only, anything else is a mistake here. */
function powerShellArgs(line) {
  const args = []
  let current = null
  for (let i = 0; i < line.length; i++) {
    const c = line[i]
    if (SINGLE_QUOTE.test(c)) {
      current ??= ''
      for (i++; ; i++) {
        assert.ok(i < line.length, `unterminated string: ${line}`)
        if (SINGLE_QUOTE.test(line[i]) && !SINGLE_QUOTE.test(line[++i] ?? '')) break
        current += line[i]
      }
      i--
    } else if (c === ' ') {
      if (current !== null) args.push(current)
      current = null
    } else {
      assert.match(c, /[\w.:=\\/-]/, `PowerShell reads ${JSON.stringify(c)} as syntax in: ${line}`)
      current = (current ?? '') + c
    }
  }
  return current === null ? args : [...args, current]
}

/** The `Legacy` command line: quotes only around an argument with white space outside its own quotes; an empty one is lost. */
function legacyCommandLine(args) {
  const needsQuotes = arg => {
    let [quotes, needs] = [0, false]
    for (let i = 0; i < arg.length; i++) {
      if (arg[i] === '"' && arg[i - 1] !== '\\') quotes++
      else if (/\s/.test(arg[i]) && quotes % 2 === 0) needs = true
    }
    return needs
  }
  return args.map(arg => (needsQuotes(arg) ? `"${arg}"` : arg)).join(' ')
}

/** cmd.exe's commands on one line; `^` escapes outside quotes, and a line break ends the line. */
function cmdCommands(line) {
  const commands = ['']
  let quoted = false
  for (let i = 0; i < line.length; i++) {
    const c = line[i]
    if (c === '"') quoted = !quoted
    if (/[\r\n]/.test(c) || (!quoted && /[&|<>]/.test(c))) commands.push('')
    else if (!quoted && c === '^') commands[commands.length - 1] += line[++i] ?? ''
    else commands[commands.length - 1] += c
  }
  return commands
}

/** The C runtime's argument rules, as Node starts with. */
function argv(line) {
  const args = []
  let [current, quoted] = [null, false]
  for (let i = 0; i < line.length; i++) {
    const [slashes] = /^\\*/.exec(line.slice(i))
    if (slashes !== '' && line[i + slashes.length] === '"') {
      current = (current ?? '') + '\\'.repeat(slashes.length >> 1)
      i += slashes.length
      if (slashes.length % 2 === 1) {
        current += '"'
        continue
      }
    } else if (slashes !== '') {
      current = (current ?? '') + slashes
      i += slashes.length - 1
      continue
    }
    if (line[i] === '"') {
      current ??= ''
      if (quoted && line[i + 1] === '"') current += line[++i]
      else quoted = !quoted
    } else if (!quoted && /[ \t]/.test(line[i])) {
      if (current !== null) args.push(current)
      current = null
    } else current = (current ?? '') + line[i]
  }
  return current === null ? args : [...args, current]
}

/** What a pasted `kovo …` line does on Windows: the arguments Kovo gets, and every other command that runs. */
function runOnWindows(printed) {
  assert.match(printed, /^kovo /)
  const typed = `kovo.cmd ${legacyCommandLine(powerShellArgs(printed.slice('kovo '.length)))}`
  const expanded = typed.replace(/%([^%]+)%/g, (all, name) => ENV[name] ?? all)
  const [batch, ...others] = cmdCommands(expanded)
  // kovo.cmd: `"node.exe" "kovo.mjs" %*`, a second reading of the same text.
  const [node, ...more] = cmdCommands(`node.exe ${batch.slice('kovo.cmd '.length)}`)
  return { args: argv(node).slice(1), others: [...others, ...more] }
}

// --- Values ---

const PIECES = [
  '&hostname',
  '|hostname',
  '<in',
  '>out',
  '^',
  '^&hostname',
  '%PATH%',
  '%X%',
  '%20',
  '"',
  '"&hostname&"',
  "'",
  "';hostname;'",
  '\u2019;hostname;\u2019',
  '`hostname`',
  '$(hostname)',
  ' ',
  '  a b',
  '\nhostname\n',
  '\r\nhostname',
  '\\',
  '\\"',
  "\\'",
  '\\\\',
  '!X!',
  ';hostname',
  '(a)',
  '{"x":1}',
  '#',
  '@',
  '\u001b[201~hostname\r',
  '\u2028',
  '\u00e9',
  '--json',
  '=',
]
const VALUES = ['', ...PIECES.flatMap(a => [a, `/p?x=1${a}`, ...PIECES.map(b => `/p${a}x${b}`)])]
const UNSAFE_ON_WINDOWS = /["%\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u

test('the parser model shows the reported bug: the old quoting runs a second command', () => {
  const old = "kovo persona add --login-url 'http://app-a:3000/login?next=/inbox&hostname'"
  assert.deepEqual(runOnWindows(old).others, ['hostname'])
  assert.deepEqual(runOnWindows(`kovo x '"a%PATH%"'`).others.length > 0, true)
  assert.deepEqual(runOnWindows(`kovo x '"a"b&hostname"'`).others, ['hostname"'])
  assert.deepEqual(argv('"ab\\"c" "\\\\" d'), ['ab"c', '\\', 'd'], "Microsoft's own example")
})

test('a printed Windows command gives kovo the exact value or a placeholder, and runs nothing else', () => {
  for (const value of VALUES) {
    const args = ['persona', 'test', 'ada', '--verify-path', value, '--project', PROJECT]
    const printed = kovoCommand(args, WINDOWS)
    const { args: got, others } = runOnWindows(printed)
    assert.deepEqual(others, [], printed)
    if (UNSAFE_ON_WINDOWS.test(value)) {
      assert.ok(isLeftOut(got[4]), printed)
      assert.match(got[4], /^<the --verify-path value, which Kovo left out because /)
      assert.deepEqual(got.toSpliced(4, 1), args.toSpliced(4, 1), printed)
    } else assert.deepEqual(got, args, printed)
  }
})

test('the POSIX form gives a real sh the exact value or a placeholder, and runs nothing else', () => {
  const lines = VALUES.map(value => kovoCommand([value, 'end'], LINUX))
  const script = `hostname() { printf RAN; }; kovo() { printf '%s\\0' "$@"; }\n${lines.join('\n')}\n`
  const out = execFileSync('sh', ['-s'], { input: script, encoding: 'utf8' }).split('\0')
  assert.equal(out.length, VALUES.length * 2 + 1)
  VALUES.forEach((value, i) => {
    const control = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(value.replaceAll('\n', ''))
    if (control) assert.ok(isLeftOut(out[i * 2]), JSON.stringify(value))
    else assert.equal(out[i * 2], value)
    assert.equal(out[i * 2 + 1], 'end')
  })
})

test('no backslash or quote stands inside POSIX single quotes, where fish would read an escape', () => {
  for (const value of VALUES) {
    const outside = shellQuote(value).replaceAll(/\\[\\']/g, '')
    for (const [, inside] of outside.matchAll(/'([^']*)'/g))
      assert.ok(!inside.includes('\\'), value)
  }
})

// --- Where values come from ---

const saved = verifyPath =>
  personaView({
    id: 'id-ada',
    handle: 'ada',
    authKind: 'login',
    originAllowlist: ['http://app-a:3000'],
    loginConfig: { adapter: 'browser_session', email: 'ada@app-a.test', verifyPath },
  })

test('a check path the tested app chose is quoted for the shell, and left to the server when it cannot be', () => {
  const command = path =>
    personaCoverage([saved(path)], PROJECT, {}, WINDOWS).accounts.notWorking[0].command
  const plain = ['persona', 'test', 'ada', '--project', PROJECT]
  const path = '/api/account?x=1&hostname'
  assert.deepEqual(runOnWindows(command(path)), {
    args: [...plain, '--verify-path', path],
    others: [],
  })
  // `kovo persona test` without a path sends the saved one.
  assert.deepEqual(runOnWindows(command('/a?x=%PATH%&hostname')), { args: plain, others: [] })
})

test('the commands that ask for a better path keep their <path> on Windows', () => {
  const failing = {
    ...saved(null),
    signIn: { state: 'failing', outcome: 'inconclusive', path: '/', status: 200 },
  }
  const fixes = coverageFixes(personaCoverage([failing], PROJECT, {}, WINDOWS), PROJECT, WINDOWS)
  const [page, post] = fixes.map(fix => runOnWindows(fix.command))
  assert.deepEqual([page.args.at(-1), page.others], ['/<path>', []])
  assert.deepEqual(post.args.slice(-5), [
    '--verify',
    'POST /<path>',
    '--verify-body',
    '{}',
    '--verify-read-only',
  ])
})

test('the persona add line for the user keeps a sign-in URL whole', () => {
  const url = 'http://app-a:3000/login?next=/inbox&hostname'
  const flags = {
    handle: 'ada',
    kind: 'login',
    email: 'ada@app-a.test',
    'login-url': url,
    role: '100% "x"',
  }
  const line = userPromptCommand(WINDOWS, flags, { projectId: PROJECT })
  const prefix = '& "$HOME\\.kovo\\bin\\kovo.cmd" '
  assert.ok(line.startsWith(prefix), line)
  const { args, others } = runOnWindows(`kovo ${line.slice(prefix.length)}`)
  assert.deepEqual(others, [])
  assert.equal(args[args.indexOf('--login-url') + 1], url)
  assert.match(args[args.indexOf('--role') + 1], /^<the --role value, /)
  assert.throws(
    () => checkLoginUrlOrigin(WINDOWS, 'http://b/login?a&hostname', ['http://app-a:3000']),
    error => error.hint.endsWith(`--login-url '"http://app-a:3000/login?a&hostname"'`),
  )
})

test('an origin the app sends the browser to is quoted in the advice that names it', () => {
  const blocked = {
    url: 'http://x&hostname/login',
    code: 'c',
    reason: 'r',
    needed: true,
    refusedBy: 'origin_limit',
  }
  const observed = parseSignInObservation(
    withCause({ step: 'password', blockedRequests: [blocked] }),
  )
  const text = ctx =>
    signInObservationFix(observed, ['ada'], PROJECT, { kind: 'unknown' }, ctx)[0].text
  assert.ok(text(WINDOWS).endsWith(`another --origin '"http://x&hostname"'`))
  assert.ok(text(LINUX).endsWith("another --origin 'http://x&hostname'"))
})

test('a folder and its script names are quoted for kovo.cmd and for git, which is not a batch file', () => {
  const lab = {
    ...{ kind: 'cwd', repo: 'C:\\a&hostname\\', selectedRepo: null, platform: 'win32' },
    labFile: null,
  }
  const { args, others } = runOnWindows(labCommand(lab, 'kovo lab boot --json'))
  assert.deepEqual([args, others], [['lab', 'boot', '--repo', lab.repo, '--json'], []])
  let shown = ''
  const emit = withCrlfWarning(
    (_s, _m, _d, fixes) => (shown = fixes[0].text),
    WINDOWS,
    'C:\\my app',
    ["a&b';x.sh"],
  )
  emit('ok', '')
  assert.ok(
    shown.includes("git -C 'C:/my app' rm --cached -q -- 'a&b'';x.sh'; git -C 'C:/my app' -c "),
    shown,
  )
})

// --- What Kovo keeps, and reads back ---

test('a path or URL with a line break or control character is refused before it is saved, on every OS', async () => {
  const login = { handle: 'ada', kind: 'login', email: 'ada@app-a.test' }
  for (const bad of ['/a\nhostname', '/a\rhostname', '/a\u001b[201~', '/a\u2028b']) {
    assert.throws(
      () => checkAddFlags({ ...login, 'verify-path': bad }),
      /--verify-path holds a line break/,
    )
    assert.throws(
      () => checkAddFlags({ ...login, 'login-url': `http://app-a${bad}` }),
      /--login-url holds/,
    )
    assert.throws(() => verifyTarget({ 'verify-path': bad }), /holds a line break/)
    const request = { method: 'POST', path: bad, body: '{}', readOnly: true }
    assert.ok(!personaVerifyRequestSchema.safeParse(request).success, JSON.stringify(bad))
  }
  const kept = []
  const row = { authKind: 'cookie', originAllowlist: ['http://app-a:3000'] }
  const boundaryRows = {
    findProjectPersona: () => row,
    updateProjectPersona: (_project, _persona, patch) => kept.push(patch.verifyPath),
  }
  const good = '/a?x=1&y=%20\u00e9'
  for (const path of ['/a\nhostname', '/a\u0085b', good])
    saveCheckRequest({ boundaryRows }, 'p', 'a', {
      origin: 'http://app-a:3000',
      request: { method: 'GET', path },
    })
  assert.deepEqual(kept, [good])
  assert.deepEqual(verifyArgs(verifyTarget({ 'verify-path': good })), ['--verify-path', good])
})

test('a placeholder pasted back as it is never becomes the value', async () => {
  const { args } = runOnWindows(kovoCommand(['persona', 'add', '--tenant', 'a%b'], WINDOWS))
  const body = () => assert.fail('must not run')
  await assert.rejects(
    agentCommand({}, { tenant: args.at(-1) }, 'persona add', body),
    /Replace the <placeholder> of --tenant/,
  )
})

test('a piped password and JSON body lose only what PowerShell adds', async () => {
  const io = text => ({ readStdin: async () => ({ kind: 'text', text }) })
  for (const [piped, secret] of [
    ['lab-ada\r\n', 'lab-ada'],
    ['\ufefflab-ada\r\n', 'lab-ada'],
    ['lab-ada\n', 'lab-ada'],
    [' lab ada \r\n\r\n', ' lab ada \r\n'],
  ])
    assert.deepEqual(await readSecret({ 'secret-stdin': true }, io(piped)), {
      kind: 'secret',
      value: secret,
    })
  const flags = { verify: 'POST /api/me', 'verify-body': '-', 'verify-read-only': true }
  const target = verifyTarget(await withPipedBody(flags, io('{"x":"a&b"}\r\n')))
  assert.equal(target.request.body, '{"x":"a&b"}')
  const tty = { readStdin: async () => ({ kind: 'tty' }) }
  await assert.rejects(withPipedBody(flags, tty), /reads the JSON from a pipe/)
})
