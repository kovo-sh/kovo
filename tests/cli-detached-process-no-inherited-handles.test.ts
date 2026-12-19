/**
 * Shared detached spawner (`packages/cli/src/detached-process.mjs`). On Windows a Node `spawn` hands every inheritable
 * handle (the agent's stdout pipe passed through `powershell.exe` -> `kovo.cmd`) to the detached child, so the agent
 * hangs until the background job ends. win32 launches go through WMI `Win32_Process.Create` instead. Hermetic: fake
 * `spawn` / `spawnSync` ports, plus one synchronous child Node
 * that only reports win32 (no powershell.exe on its PATH, so nothing is launched).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'

const SRC = join(resolve(import.meta.dirname, '..'), 'packages', 'cli', 'src')
const detached: any = await import(pathToFileURL(join(SRC, 'detached-process.mjs')).href)

const SECRET = 'sk-or-v1-never-forwarded'
const NODE = 'C:\\Program Files\\Kovo Runtime\\node.exe'

/** The Microsoft C runtime argv parser (CommandLineToArgvW rules for arguments after the program name). */
function parseWindowsCommandLine(line: string): string[] {
  const args: string[] = []
  let i = 0
  while (i < line.length) {
    while (line[i] === ' ' || line[i] === '\t') i += 1
    if (i >= line.length) break
    let arg = ''
    let inQuotes = false
    while (i < line.length && (inQuotes || (line[i] !== ' ' && line[i] !== '\t'))) {
      if (line[i] === '\\') {
        let slashes = 0
        while (line[i] === '\\') {
          slashes += 1
          i += 1
        }
        if (line[i] !== '"') {
          arg += '\\'.repeat(slashes)
          continue
        }
        arg += '\\'.repeat(Math.floor(slashes / 2))
        if (slashes % 2 === 1) {
          arg += '"'
          i += 1
          continue
        }
      }
      if (line[i] === '"') inQuotes = !inQuotes
      else arg += line[i]
      i += 1
    }
    args.push(arg)
  }
  return args
}

function winPorts(result: {
  status: number | null
  stdout: string
  stderr?: string
  error?: Error
}) {
  const calls: { command: string; args: string[]; options: any }[] = []
  return {
    calls,
    ports: {
      platform: 'win32',
      execPath: NODE,
      cwd: () => 'C:\\Users\\dev\\my app',
      spawn: () => {
        throw new Error('win32 launches must not use Node spawn (it leaks inheritable handles)')
      },
      spawnSync: (command: string, args: string[], options: any) => {
        calls.push({ command, args, options })
        return { stderr: '', ...result }
      },
    },
  }
}

const decodeRequest = (input: string) => JSON.parse(Buffer.from(input, 'base64').toString('utf8'))

test('win32 detached launch goes through WMI Win32_Process.Create with a constant encoded script and stdin request', () => {
  const payload = {
    home: 'C:\\Users\\dev\\.kovo\\',
    task: { kind: 'lab', repo: 'C:\\src\\a "quoted" dir\\' },
  }
  const { calls, ports } = winPorts({ status: 0, stdout: '4242\r\n' })
  const pid = detached.startDetachedNode(
    {
      entry: 'C:\\Users\\dev\\.kovo\\cli\\src\\setup-jobs.mjs',
      payload,
      env: {
        PATH: 'C:\\Windows',
        KOVO_HOME: 'C:\\Users\\dev\\.kovo',
        OPENROUTER_API_KEY: SECRET,
        '=C:': 'C:\\',
        GONE: undefined,
      },
    },
    ports,
  )
  assert.equal(pid, 4242)
  assert.equal(calls.length, 1)
  const [{ command, args, options }] = calls
  assert.equal(command, 'powershell.exe')
  assert.deepEqual(args.slice(0, 3), ['-NoProfile', '-NonInteractive', '-EncodedCommand'])
  assert.equal(args.length, 4)
  const script = Buffer.from(args[3], 'base64').toString('utf16le')
  assert.match(script, /Invoke-CimMethod -ClassName Win32_Process -MethodName Create/)
  assert.match(script, /EnvironmentVariables = \[string\[\]\]\$request\.env/)
  assert.match(script, /CreateFlags = \[uint32\]520/)
  // Nothing request-specific (paths, payload, env) is on PowerShell's argv: the script is a constant.
  assert.ok(!args.join(' ').includes('setup-jobs') && !args.join(' ').includes(SECRET))
  assert.equal(options.windowsHide, true)
  assert.ok(options.timeout > 0)

  const request = decodeRequest(options.input)
  assert.equal(request.cwd, 'C:\\Users\\dev\\my app')
  assert.deepEqual(parseWindowsCommandLine(request.commandLine), [
    NODE,
    'C:\\Users\\dev\\.kovo\\cli\\src\\setup-jobs.mjs',
    JSON.stringify(payload),
  ])
  assert.deepEqual(request.env, ['PATH=C:\\Windows', 'KOVO_HOME=C:\\Users\\dev\\.kovo'])
  assert.ok(!options.input.includes(SECRET) && !JSON.stringify(request).includes(SECRET))
})

test('win32 command line quoting round-trips hostile arguments through the C runtime argv rules', () => {
  const hostile = [
    '',
    'plain',
    'with space',
    'trailing\\',
    'trailing\\\\',
    'C:\\dir with space\\',
    '"',
    '\\"',
    'a\\\\"b',
    '"; Start-Process calc; "',
    '& whoami | % $env:PATH `n',
    '%PATH% ^& ! ü 漢字',
    '\t tab',
  ]
  const { calls, ports } = winPorts({ status: 0, stdout: '7' })
  for (const value of hostile) {
    detached.startDetachedNode({ entry: value, payload: { value }, env: {} }, ports)
    const request = decodeRequest(calls.at(-1)!.options.input)
    assert.deepEqual(parseWindowsCommandLine(request.commandLine), [
      NODE,
      value,
      JSON.stringify({ value }),
    ])
  }
})

test('win32 launch failures fail closed with a redacted reason instead of a fake pid', () => {
  for (const result of [
    { status: 1, stdout: '', stderr: 'noise\nWin32_Process.Create returned 9' },
    { status: 0, stdout: 'not a pid' },
    { status: 0, stdout: '0' },
    { status: null, stdout: '', error: new Error('spawnSync powershell.exe ETIMEDOUT') },
  ]) {
    const { ports } = winPorts(result)
    assert.throws(
      () =>
        detached.startDetachedNode(
          { entry: 'C:\\e.mjs', payload: {}, env: { OPENROUTER_API_KEY: SECRET } },
          ports,
        ),
      (error: any) =>
        error.name === 'CliError' &&
        /^Kovo could not start a background process: /.test(error.message) &&
        !error.message.includes(SECRET),
    )
  }
})

test('posix detached launch keeps the Node spawn path, detached and unref-ed, without the provider key', () => {
  const calls: any[] = []
  let unrefed = false
  const pid = detached.startDetachedNode(
    {
      entry: '/home/dev/.kovo/cli/src/image-prefetch.mjs',
      payload: { images: ['x'] },
      env: { A: '1', OPENROUTER_API_KEY: SECRET },
    },
    {
      platform: 'linux',
      execPath: '/home/dev/.kovo/runtime/node/bin/node',
      cwd: () => '/repo',
      spawnSync: () => {
        throw new Error('posix launches use spawn')
      },
      spawn: (command: string, args: string[], options: any) => {
        calls.push({ command, args, options })
        return { pid: 31, unref: () => (unrefed = true) }
      },
    },
  )
  assert.equal(pid, 31)
  assert.ok(unrefed)
  assert.deepEqual(calls, [
    {
      command: '/home/dev/.kovo/runtime/node/bin/node',
      args: ['/home/dev/.kovo/cli/src/image-prefetch.mjs', '{"images":["x"]}'],
      options: { detached: true, stdio: 'ignore', windowsHide: true, env: { A: '1' } },
    },
  ])
})

test('every detached background launcher (jobs, sign-in listener, image prefetch) takes the shared win32 WMI path', t => {
  // A child Node that reports win32 and has no powershell.exe on PATH: each module's real default launcher must
  // reach the shared spawner's WMI launch (and fail closed there), never a Node spawn of its own.
  const scratch = mkdtempSync(join(tmpdir(), 'kovo-detached-'))
  t.after(() => rmSync(scratch, { recursive: true, force: true }))
  const home = join(scratch, '.kovo')
  const url = (file: string) => JSON.stringify(pathToFileURL(join(SRC, file)).href)
  const script = `
    Object.defineProperty(process, 'platform', { value: 'win32' })
    const env = { PATH: ${JSON.stringify(join(scratch, 'empty-bin'))}, OPENROUTER_API_KEY: ${JSON.stringify(SECRET)} }
    const home = ${JSON.stringify(home)}
    const jobs = await import(${url('background-job.mjs')})
    const signin = await import(${url('openrouter-signin.mjs')})
    const prefetch = await import(${url('image-prefetch.mjs')})
    const ctx = { env, now: () => 0, sleep: async () => {} }
    const outcome = async run => {
      try {
        return { kind: 'returned', value: await run() }
      } catch (error) {
        return { kind: 'threw', name: error.name, message: error.message }
      }
    }
    process.env.PATH = env.PATH
    const results = {
      jobs: await outcome(() => jobs.detachedSpawner(${JSON.stringify(join(scratch, 'entry.mjs'))}, env)(home, 'start', { kind: 'start' }, 0)),
      signin: await outcome(() => signin.browserSignIn(ctx, home, { sink: 'save', conn: null, openUrl: async () => {} })),
      prefetch: await outcome(() => prefetch.startImagePrefetch(ctx, { home, images: ['ghcr.io/kovo-sh/kovo:v0.0.0'] })),
    }
    console.log(JSON.stringify(results))
  `
  const run = spawnSync(process.execPath, ['--input-type=module', '-e', script], {
    encoding: 'utf8',
    timeout: 30_000,
  })
  assert.equal(run.status, 0, run.stderr)
  const results = JSON.parse(run.stdout.trim().split('\n').at(-1)!)
  for (const name of ['jobs', 'signin', 'prefetch']) {
    assert.equal(results[name].kind, 'threw', `${name}: ${JSON.stringify(results[name])}`)
    assert.equal(results[name].name, 'CliError', name)
    assert.ok(
      results[name].message.startsWith('Kovo could not start a background process: '),
      results[name].message,
    )
    assert.ok(results[name].message.includes('powershell.exe'), results[name].message)
    assert.ok(!results[name].message.includes(SECRET), name)
  }
})
