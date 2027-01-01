// @linux-only: two cases need Linux
/**
 * What a person sees while setup runs: one living line under the running step (what happens, for how long, a bar where the
 * amount is known) and one short line per finished step. A stand-in console shows what the drawing leaves on the screen;
 * the program that is fed a file is a real one, and Ctrl+C goes to a real process.
 */
import assert from 'node:assert/strict'
import { createHook } from 'node:async_hooks'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'
import { publishJob, readJob } from '../packages/cli/src/background-job.mjs'
import {
  downloadAmount,
  imageArchivePath,
  pullFollower,
} from '../packages/cli/src/image-prefetch.mjs'
import { feedDistro } from '../packages/cli/src/runtime/windows.mjs'
import { provisionDistro } from '../packages/cli/src/runtime/windows-distro.mjs'
import * as windows from '../packages/cli/src/runtime/windows.mjs'
import { identityOf } from '../packages/cli/src/process-identity.mjs'
import { labJobName, loadImages, runJobTask } from '../packages/cli/src/setup-jobs.mjs'
import { resolveStackConfig } from '../packages/cli/src/stack.mjs'
import {
  elapsedText,
  knownAmount,
  percentOf,
  screenOf,
  stepLines,
} from '../packages/cli/src/terminal-progress.mjs'
import { createContext, defaultRunner } from '../packages/cli/src/util.mjs'
import { harness } from './helpers/cli-setup-harness.ts'
import { startForTest } from './helpers/spawn-async.ts'

const MB = 1024 * 1024
const ASCII = { done: 'ok', failed: 'x', open: '>' }
const CONTROL = /[\u0000-\u0009\u000b-\u001f\u007f-\u009f]/
const OK = { code: 0, stdout: '', stderr: '' }

function tempDir(t) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-progress-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** A console of `size.columns`: it keeps its lines, breaks a line that is too long, and knows the codes the drawing uses. */
function fakeConsole(size) {
  const lines = ['']
  let row = 0
  let column = 0
  let cursor = true
  const put = char => {
    if (column === size.columns) [row, column] = [row + 1, 0]
    while (lines.length <= row) lines.push('')
    lines[row] =
      lines[row].slice(0, column).padEnd(column) + char + lines[row].slice(column + char.length)
    column += 1
  }
  const code = (count, letter) => {
    if (letter === 'A') row = Math.max(0, row - Number(count || 1))
    else if (letter === 'K') lines[row] = lines[row].slice(0, column)
    else if (letter === 'J') {
      lines.splice(row + 1)
      lines[row] = lines[row].slice(0, column)
    } else assert.fail(`unknown code ${count}${letter}`)
  }
  return {
    write(text) {
      for (const [part] of text.matchAll(/\x1b\[\?25[lh]|\x1b\[\d*[A-Za-z]|[^\x1b]/gu)) {
        if (part.startsWith('\x1b[?25')) cursor = part.endsWith('h')
        else if (part.startsWith('\x1b')) code(part.slice(2, -1), part.at(-1))
        else if (part === '\r') column = 0
        else if (part === '\n') {
          ;[row, column] = [row + 1, 0]
          while (lines.length <= row) lines.push('')
        } else put(part)
      }
    },
    shown: () => lines.map(line => line.trimEnd()).filter(line => line !== ''),
    cursor: () => cursor,
    /** A console breaks the lines that are on it when it gets narrower. */
    narrow(columns) {
      size.columns = columns
      const broken = lines.map(line => line.match(new RegExp(`.{1,${columns}}`, 'g')) ?? [''])
      row = broken.slice(0, row).flat().length
      lines.splice(0, lines.length, ...broken.flat())
    },
  }
}

/** The drawing on a stand-in console, with a clock the test moves. */
function drawing({ columns = 100, rows = 30, kind = 'console' } = {}) {
  const size = { columns, rows }
  const screen = fakeConsole(size)
  const world = { now: 0, tick: () => {}, printed: '' }
  const steps = stepLines({
    screen:
      kind === 'console'
        ? { kind, columns: () => size.columns, rows: () => size.rows, marks: ASCII }
        : { kind },
    print: text => {
      world.printed += `${text}\n`
      screen.write(`${text}\n`)
    },
    margin: '    ',
    now: () => world.now,
    every: (_ms, tick) => {
      world.tick = tick
      return () => (world.tick = () => {})
    },
    onExit: () => () => {},
  })
  const after = ms => {
    world.now += ms
    world.tick()
    return screen.shown()
  }
  return { steps, after, world, ...screen }
}

const START = {
  line: '  [3/7] Starting Kovo (about 5 minutes the first time)',
  head: '[3/7]',
  title: 'Starting Kovo (about 5 minutes the first time)',
}
const LOADING = 'loading Kovo image 1 of 2 (612 MB)'

test('an amount has a total and something left, so no percentage is made up and none is 100', () => {
  assert.deepEqual(knownAmount(1, 4, 'bytes'), { done: 1, total: 4, unit: 'bytes' })
  for (const [done, total] of [
    [4, 4],
    [5, 4],
    [0, 0],
    [1, Number.NaN],
    [1, Infinity],
    [-1, 4],
  ])
    assert.equal(knownAmount(done, total, 'bytes'), null, `${done} of ${total}`)
  assert.equal(percentOf({ done: 999_999_999, total: 1_000_000_000, unit: 'bytes' }), 99)
})

test('a known amount is a bar with its percentage, in place, and it never goes back', () => {
  const d = drawing()
  d.steps.begin(START)
  assert.deepEqual(d.after(0), [`    >  [3/7] ${START.title}`, '       /  0 s'])
  d.steps.progress(LOADING, knownAmount(45, 100, 'bytes'), 0)
  assert.deepEqual(d.after(130_000), [
    `    >  [3/7] ${START.title}`,
    `       - [#######---------] 45%  2 min 10 s  ${LOADING}`,
  ])
  d.steps.progress(LOADING, knownAmount(30, 100, 'bytes'), 0)
  assert.match(d.after(1000)[1], / 45% /)
  assert.equal(d.cursor(), false)
})

test('an unknown amount is a moving sign and the time, for as long as it takes', () => {
  const d = drawing()
  d.steps.begin(START)
  d.steps.progress('starting the Kovo server', null, 0)
  const seen = [1000, 250, 250, 20 * 60_000].map(ms => d.after(ms)[1])
  assert.equal(new Set(seen).size, 4, 'something moves in every frame')
  assert.match(seen[3], /^ {7}\S {2}20 min 1 s {2}starting the Kovo server$/)
  assert.doesNotMatch(seen.join('\n'), /%|#/)
  assert.match(d.shown()[0], /about 5 minutes the first time/, 'how long is normal stays there')
})

test('work goes from a known to an unknown amount and on: the bar goes, and comes back no lower', () => {
  const d = drawing()
  d.steps.begin(START)
  const percent = (label, amount) => {
    d.steps.progress(label, amount, 0)
    return / (\d+)% /.exec(d.after(250)[1])?.[1] ?? null
  }
  assert.equal(percent(LOADING, null), null)
  assert.equal(percent(LOADING, knownAmount(60, 100, 'bytes')), '60')
  assert.equal(percent('unpacking', null), null)
  assert.equal(percent(LOADING, knownAmount(50, 100, 'bytes')), '60')
  assert.equal(percent('another download', knownAmount(1, 40, 'bytes')), '2', 'other work')
})

test('a finished step is one short line with its time, a failed one says so in the same place', () => {
  const d = drawing()
  d.steps.begin(START)
  d.steps.progress(LOADING, null, 0)
  d.after(252_000)
  d.steps.note('  [kovo] something the user has to know')
  d.steps.end('done')
  assert.equal(d.cursor(), true)
  d.steps.begin({ line: '', head: '[6/7]', title: 'Starting the app in the lab (a few minutes)' })
  assert.equal(d.after(3000).length, 4)
  d.steps.end('failed')
  assert.deepEqual(d.shown(), [
    '  [kovo] something the user has to know',
    '    ok [3/7] Starting Kovo - 4 min 12 s',
    '    x  [6/7] Starting the app in the lab - failed after 3 s',
  ])
  assert.equal(d.cursor(), true)
})

test('a finished step that setup only looks at again is not listed twice', () => {
  const d = drawing()
  for (const ms of [3000, 1000]) {
    d.steps.begin(START)
    d.after(ms)
    d.steps.end('done')
    assert.deepEqual(d.shown(), ['    ok [3/7] Starting Kovo - 3 s'])
  }
  d.steps.begin(START)
  d.steps.progress('starting the Kovo server', null, 4000)
  d.after(2000)
  d.steps.end('done')
  assert.equal(d.shown().length, 2, 'it was started again')
})

test('a step that waits for another one is not called finished', () => {
  const d = drawing()
  d.steps.begin(START)
  d.after(5000)
  d.steps.begin({ line: '', head: '[2/7]', title: 'Preparing the sandbox (a few seconds)' })
  d.after(1000)
  d.steps.end('person')
  assert.deepEqual(d.shown(), [
    '    >  [3/7] Starting Kovo - not finished yet (after 5 s)',
    '    >  [2/7] Preparing the sandbox - waits for you (after 1 s)',
  ])
})

test('the time counts from the start of a job that ran before this window opened', () => {
  const d = drawing()
  d.world.now = 90_000
  d.steps.begin(START)
  d.steps.progress(LOADING, null, 30_000)
  assert.match(d.after(0)[1], / 1 min 0 s /)
})

test('the time is that of the work: what the user takes does not count', async () => {
  const last = d => {
    d.steps.end('done')
    return d.shown().at(-1)
  }
  // A job that ended while the user was asked, and one that still runs.
  for (const [isOver, text] of [
    [true, '1 min 20 s'],
    [false, '6 min 25 s'],
  ]) {
    const d = drawing()
    d.steps.begin(START)
    d.steps.hasJob()
    d.steps.progress(LOADING, null, 0)
    await d.steps.userTurn(async () => void d.after(385_000))
    if (isOver) d.steps.jobTook(80_000)
    assert.equal(last(d), `    ok [3/7] Starting Kovo - ${text}`)
  }
  // No job: the clock stands still meanwhile.
  const d = drawing()
  d.steps.begin(START)
  d.after(2000)
  await d.steps.userTurn(async () => assert.match(d.after(60_000)[1], / 2 s$/))
  d.after(1000)
  assert.equal(last(d), '    ok [3/7] Starting Kovo - 3 s')
})

test('a narrow window, one made narrower and long texts leave nothing behind', () => {
  const long = `building web (12 min; build step: builder 2/9; ${'output '.repeat(20)}/a/${'path'.repeat(20)})`
  for (const columns of [24, 40, 60, 80, 120]) {
    const d = drawing({ columns })
    d.steps.begin(START)
    d.steps.progress(long, knownAmount(3, 10, 'units'), 0)
    for (let i = 0; i < 5; i++)
      for (const line of d.after(1000)) assert.ok(line.length < columns, `${columns}: ${line}`)
    assert.match(d.shown().join(' '), / 30% /)
    d.steps.progress('short', null, 0)
    d.after(1000)
    d.steps.end('done')
    assert.equal(
      d
        .shown()
        .map(line => line.trim())
        .join(' '),
      'ok [3/7] Starting Kovo - 6 s',
      `${columns} columns`,
    )
  }
  const smaller = drawing({ columns: 100 })
  smaller.steps.begin(START)
  smaller.steps.progress(LOADING, null, 0)
  smaller.after(250)
  smaller.narrow(30)
  assert.ok(smaller.after(250).every(line => line.length < 30))
  smaller.steps.end('done')
  assert.deepEqual(smaller.shown(), ['    ok [3/7] Starting Kovo -', '       0 s'])
  const flat = drawing({ columns: 40, rows: 6 })
  flat.steps.begin(START)
  flat.steps.progress(long, null, 0)
  assert.ok(flat.after(250).length < 6, 'no higher than the window')
})

test('characters that move the cursor never reach the terminal', () => {
  const d = drawing()
  d.steps.begin(START)
  d.steps.progress('one\r\ntwo\x1b[2Jthree‮', null, 0)
  assert.match(d.after(250)[1], /one two \[2Jthree$/)
})

test('a question of setup is under its step, and the living line waits until it is answered', async () => {
  const d = drawing()
  d.steps.begin({ line: '', head: '[5/7]', title: 'Choosing the app (about a minute)' })
  await d.steps.pausedFor(async () => {
    assert.equal(d.cursor(), true)
    const before = d.world.printed
    d.after(5000)
    assert.equal(d.world.printed, before)
    assert.deepEqual(d.shown(), ['    >  [5/7] Choosing the app (about a minute)'])
  })
  assert.equal(d.after(250).length, 2)
  d.steps.end('done')
  assert.equal(d.shown().at(-1), '    ok [5/7] Choosing the app - 5 s')
  assert.equal(d.shown().length, 2)
})

test('output that is no console gets plain lines, each once', () => {
  const d = drawing({ kind: 'plain' })
  d.steps.begin(START)
  d.steps.progress(LOADING, knownAmount(1, 100, 'bytes'), 0)
  d.after(1000)
  d.steps.progress(LOADING, knownAmount(50, 100, 'bytes'), 0)
  d.after(1000)
  d.steps.end('done')
  assert.equal(
    d.world.printed,
    `${START.line}\n       ${LOADING}\n    ok [3/7] Starting Kovo - 2 s\n`,
  )
  assert.doesNotMatch(d.world.printed, CONTROL)
})

test('which terminal gets which check mark', () => {
  const tty = { isTTY: true, columns: 80, rows: 25 }
  const mark = (platform, env) => {
    const screen = screenOf(tty, { platform, env })
    return screen.kind === 'console' ? screen.marks.done : screen.kind
  }
  assert.equal(mark('win32', {}), 'ok')
  assert.equal(mark('win32', { KOVO_CONSOLE_CHECK_MARK: '1' }), '√')
  assert.equal(mark('win32', { WT_SESSION: 'x' }), '✓')
  assert.equal(mark('darwin', { LANG: 'en_US.UTF-8' }), '✓')
  assert.equal(mark('linux', { LANG: 'C' }), 'ok')
  assert.equal(mark('linux', { LANG: 'en_US.UTF-8', TERM: 'dumb' }), 'plain')
  assert.deepEqual(screenOf({}, { platform: 'win32', env: {} }), { kind: 'plain' })
  assert.deepEqual([elapsedText(59_999), elapsedText(3_720_000)], ['59 s', '1 h 2 min'])
  // Windows PowerShell reads the script in the code page of the computer: a check mark in it would arrive as other signs.
  const script = readFileSync(
    join(import.meta.dirname, '../packages/cli/assets/windows/resume.ps1'),
    'latin1',
  )
  assert.match(script, /\$env:KOVO_CONSOLE_CHECK_MARK = '1'/)
  assert.doesNotMatch(script, /[^\x00-\x7f]/)
})

/** A real process that draws a step on what it takes for a console, then does `then`. */
function drawingProcess(t, then) {
  const url = pathToFileURL(join(import.meta.dirname, '../packages/cli/src/terminal-progress.mjs'))
  const script = `
    import { writeSync } from 'node:fs'
    import { stepLines } from ${JSON.stringify(url.href)}
    const screen = { kind: 'console', columns: () => 80, rows: () => 25, marks: ${JSON.stringify(ASCII)} }
    const steps = stepLines({ screen, print: text => writeSync(1, text + '\\n'), margin: '', now: Date.now, goesOn: 'The job goes on.' })
    steps.begin({ line: '', head: '[3/7]', title: 'Starting Kovo (minutes)' })
    ${then}`
  const { child, output } = startForTest(
    t,
    process.execPath,
    ['--input-type=module', '-e', script],
    { cwd: import.meta.dirname, env: process.env },
  )
  const drew = new Promise(resolve => child.stdout.once('data', resolve))
  const ended = new Promise(resolve =>
    child.on('close', (code, signal) => resolve({ code, signal, out: output() })),
  )
  return { child, drew, ended }
}

test(
  'the cursor comes back after Ctrl+C, which still ends the command, and after an error',
  { skip: process.platform === 'win32' },
  async t => {
    const waiting = drawingProcess(t, 'setTimeout(() => {}, 60_000)')
    await waiting.drew
    waiting.child.kill('SIGINT')
    const stopped = await waiting.ended
    assert.equal(stopped.signal, 'SIGINT')
    const withJob = drawingProcess(t, 'steps.hasJob(); setTimeout(() => {}, 60_000)')
    await withJob.drew
    withJob.child.kill('SIGINT')
    const left = await withJob.ended
    assert.equal(left.signal, 'SIGINT')
    const goesOn = fakeConsole({ columns: 80 })
    goesOn.write(left.out)
    assert.equal(goesOn.cursor(), true)
    assert.match(
      goesOn.shown().join('\n'),
      /^> {2}\[3\/7\] Starting Kovo - goes on in the background \(\d s so far\)\nThe job goes on\.$/m,
    )
    const thrown = await drawingProcess(t, "throw new Error('broken')").ended
    assert.equal(thrown.code, 1)
    for (const { out } of [stopped, thrown]) {
      const screen = fakeConsole({ columns: 80 })
      screen.write(out)
      assert.equal(screen.cursor(), true)
      assert.match(screen.shown().join('\n'), /^x {2}\[3\/7\] Starting Kovo - stopped after \d s$/m)
    }
  },
)

// ---- Where the amounts come from

/** Runs what Kovo runs in its distro on this computer, with the programs in `bin` first. */
const inDistro = bin => ({
  exec: (cmd, args, options) => {
    assert.equal(cmd, 'wsl')
    const [program, ...rest] = args.slice(args.indexOf('--exec') + 1)
    const env = { ...process.env, PATH: `${bin}:${process.env.PATH}` }
    return defaultRunner(program, rest, { ...options, env })
  },
})

test(
  'a program that is fed a file hears when it is over, and keeps its exit code and its words',
  { skip: process.platform !== 'linux' },
  async t => {
    const dir = tempDir(t)
    const file = join(dir, 'an archive $(x).tar')
    writeFileSync(file, Buffer.alloc(3 * MB))
    let read = 0
    const feed = (path, argv, onFed = () => {}) =>
      feedDistro(inDistro(dir), { kind: 'file', path }, argv, onFed)
    const slow = 'head -c 1048576 >/dev/null; sleep 0.5; cat | wc -c; echo "$1" >&2; exit 7'
    const pace = []
    const res = await feed(file, ['sh', '-c', slow, 'sh', 'its words'], piece => {
      read += piece.length
      pace.push([Date.now(), read])
    })
    assert.equal(res.code, 7, res.stderr)
    assert.equal(res.stderr.trim(), 'its words')
    assert.equal(Number(res.stdout), 2 * MB, 'all of it')
    assert.equal(read, 3 * MB)
    // What has been told while the program did not read is what fits into the pipe.
    const early = pace.filter(([at]) => at < pace[0][0] + 300).at(-1)[1]
    assert.ok(early < 1.5 * MB, `${early} bytes were told as read`)
    const gone = await feed(join(dir, 'gone'), ['cat'])
    assert.notEqual(gone.code, 0)
    assert.match(gone.stderr, /gone/)
    // A program that has read enough is not one that got too little.
    assert.equal((await feed(file, ['sh', '-c', 'head -c 9 >/dev/null'])).code, 0)
  },
)

test(
  "loading Kovo's images has one amount over both archives, and none while Docker unpacks one",
  { skip: process.platform !== 'linux' },
  async t => {
    const homedir = tempDir(t)
    const home = join(homedir, '.kovo')
    const bin = join(homedir, 'bin')
    mkdirSync(bin)
    // Reads half of the archive, then the rest, then unpacks.
    writeFileSync(
      join(bin, 'docker'),
      `#!/bin/sh
case "$1" in
  load) head -c 4194304 >/dev/null; sleep 1.3; cat >/dev/null; sleep 1.3 ;;
  image) [ "$2" = ls ] ;;
esac\n`,
    )
    chmodSync(join(bin, 'docker'), 0o755)
    const distro = inDistro(bin)
    const ctx = {
      ...createContext({ env: {}, homedir, platform: 'win32', runner: distro.exec }),
      stackRuntime: {
        kind: 'ready',
        engine: 'wsl-kovo',
        composeArgv: assert.fail,
        dockerArgv: args => ['wsl', '--exec', 'docker', ...args],
      },
    }
    const { kovoImage, workerImage } = resolveStackConfig(ctx, home, {}, { forUp: true })
    for (const image of [kovoImage, workerImage]) {
      mkdirSync(dirname(imageArchivePath(home, image)), { recursive: true })
      writeFileSync(imageArchivePath(home, image), Buffer.alloc(8 * MB))
    }
    const told = []
    const results = await loadImages(ctx, home, (label, amount) =>
      told.push({ label, at: Date.now(), percent: amount === null ? null : percentOf(amount) }),
    )
    assert.deepEqual(
      results.map(({ kind }) => kind),
      ['loaded', 'loaded'],
    )
    const labels = told.map(({ label }) => label)
    assert.deepEqual(
      labels.filter((label, i) => label !== labels[i - 1]),
      [
        'loading Kovo image 1 of 2 (8 MB)',
        'unpacking Kovo image 1 of 2 (8 MB)',
        'loading Kovo image 2 of 2 (8 MB)',
        'unpacking Kovo image 2 of 2 (8 MB)',
      ],
    )
    for (const [image, from] of [
      [1, 0],
      [2, 50],
    ]) {
      const of = what => told.filter(({ label }) => label.startsWith(`${what} Kovo image ${image}`))
      assert.ok(of('unpacking').every(({ percent }) => percent === null))
      const [first, ...loading] = of('loading')
      assert.equal(first.percent, null)
      const percents = loading.map(({ percent }) => percent)
      assert.deepEqual(
        percents,
        percents.toSorted((a, b) => a - b),
      )
      assert.ok(percents[0] >= from && percents.at(-1) < from + 50, String(percents))
      // While Docker has read half of it and rests, the amount stands there, but for what the pipe holds.
      const rest = loading.findIndex(({ at }, i) => loading[i + 1]?.at - at > 700)
      assert.ok(percents[rest] >= from + 25 && percents[rest] < from + 35, String(percents))
    }
  },
)

test("a download by the engine counts the layers that are here, by the registry's sizes", () => {
  const layers = [
    { id: 'a1b2c3d4e5f6', bytes: 30 * MB },
    { id: 'b1b2c3d4e5f6', bytes: 70 * MB },
  ]
  const downloads = [
    { image: 'one', mb: 100, older: false, layers },
    { image: 'two', mb: 100, older: false, layers: [{ id: 'c1b2c3d4e5f6', bytes: 99 * MB }] },
  ]
  const percent = (...args) => {
    const amount = downloadAmount(...args)
    return amount === null ? null : percentOf(amount)
  }
  const follow = pullFollower()
  assert.equal(percent(downloads, 0), 0)
  assert.equal(percent(downloads, 0, follow('a1b2c3d4e5f6: Already exists')), 15)
  assert.equal(percent(downloads, 0, follow('b1b2c3d4e5f6: Pulling fs layer')), 15)
  assert.equal(percent(downloads, 0, follow('b1b2c3d4e5f6: Download complete')), null, 'unpacking')
  assert.equal(percent(downloads, 1), 50)
  assert.equal(percent(downloads, 1, pullFollower()('c1b2c3d4e5f6: Download complete')), null)
  assert.equal(percent([downloads[0], { ...downloads[1], mb: null }], 0), null, 'a size is missing')
})

/** What `windows.install` tells while it downloads WSL from a server that answers with `headers`. */
async function downloadingWsl(t, headers) {
  const home = tempDir(t)
  const notices = []
  const body = () =>
    new ReadableStream({
      start(controller) {
        for (let i = 0; i < 4; i++) controller.enqueue(new Uint8Array(25))
        controller.close()
      },
    })
  const result = await windows.install({
    // No WSL: every command fails but the look at the registry, which finds no distro.
    exec: async (_cmd, args) => ({
      code: args.join(' ').includes('KOVO_LISTED=') ? 0 : 1,
      stdout: '',
      stderr: '',
    }),
    fetch: async () => new Response(body(), { headers }),
    fs: await import('node:fs/promises'),
    ...{
      homedir: () => home,
      log: () => {},
      interactive: false,
      arch: 'x64',
      sleep: async () => {},
    },
    notice: event => notices.push(event),
  })
  assert.match(result.reason, /SHA-256 mismatch/, 'the bytes are still checked')
  assert.deepEqual(new Set(notices.map(({ label }) => label)), new Set(['downloading WSL']))
  return notices.map(({ amount }) => (amount === null ? null : percentOf(amount)))
}

test('a download of Kovo itself has an amount when the server says how much comes', async t => {
  assert.deepEqual(await downloadingWsl(t, { 'content-length': '100' }), [null, 25, 50, 75, null])
  assert.deepEqual(new Set(await downloadingWsl(t, {})), new Set([null]))
  const zipped = { 'content-length': '100', 'content-encoding': 'gzip' }
  assert.deepEqual(new Set(await downloadingWsl(t, zipped)), new Set([null]))
})

test("installing Docker in the sandbox follows apk's own count", async t => {
  const notices = []
  const home = tempDir(t)
  await provisionDistro(
    {
      exec: async (_cmd, args, options) => {
        if (args.at(-1) !== '-s') return OK
        assert.match(options.input, /apk add .*--progress-fd 3 .*3>&1/)
        for (const line of [
          '(1/20) Installing containerd (2.2)',
          '50/200 install',
          '200/200 install',
        ])
          options.onLine(line)
        return { ...OK, stdout: 'KOVO_PROVISIONED\n' }
      },
      fs: await import('node:fs/promises'),
      ...{ homedir: () => home, log: () => {}, notice: event => notices.push(event) },
    },
    { title: '', command: '' },
  )
  assert.deepEqual(
    notices.map(({ label, amount }) => [label, amount && percentOf(amount)]),
    [
      ['installing Docker in the sandbox', null],
      ['installing Docker in the sandbox', 25],
      ['installing Docker in the sandbox', null],
      ['starting Docker in the sandbox', null],
    ],
  )
})

// ---- The whole window

/** The file work of this process that is under way. `process.getActiveResourcesInfo()` does not list all of it. */
const filesAtWork = new Set()
createHook({
  init: (id, type) => void (/^(FSREQ|FILEHANDLECLOSEREQ)/.test(type) && filesAtWork.add(id)),
  before: id => void filesAtWork.delete(id),
  destroy: id => void filesAtWork.delete(id),
  trackPromises: false,
}).enable()

/**
 * For a clock that a sleep moves: a turn of the event loop, and more until the jobs beside that sleep wait for no file. Their files take
 * real time, on a busy computer a lot of it, and the clock must not run on meanwhile, or a job misses what it has minutes for.
 */
async function filesDone() {
  do await new Promise(resolve => setImmediate(resolve))
  while (filesAtWork.size > 0)
}

/** The "Kovo setup" window over a clock that runs only while setup waits. Its jobs run beside it, as real ones do. */
function setupWindow(t, { columns = 100 } = {}) {
  const h = harness(t, 'win32')
  const screen = fakeConsole({ columns })
  const frames = []
  let now = Date.now()
  let tick = () => {}
  const sleep = async ms => {
    now += ms
    tick()
    frames.push(screen.shown())
    await filesDone()
  }
  Object.assign(h.setup, {
    screen: { kind: 'console', columns: () => columns, rows: () => 40, marks: ASCII },
    every: (_ms, run) => {
      tick = run
      return () => (tick = () => {})
    },
    spawnJob: (ctx, deps) => async (home, name, task, startedAt) => {
      void runJobTask(ctx, home, name, task, deps, startedAt)
      return process.pid
    },
  })
  const open = () =>
    h.cli(['setup', '--resume', '--skip-model-key', '--app-current'], {
      env: { KOVO_SETUP_WINDOW: '1' },
      now: () => now,
      sleep,
      stderr: text => screen.write(text),
    })
  /** Wait on the window's clock. */
  const until = async ms => {
    const end = now + ms
    while (now < end) await new Promise(resolve => setImmediate(resolve))
  }
  return { h, open, until, frames, screen }
}

test('the window from the first step to the last, and what an agent reads meanwhile', async t => {
  const w = setupWindow(t)
  const read = []
  w.h.setup.loadImages = async (_ctx, home, tell) => {
    tell(LOADING, null)
    await w.until(2000)
    tell(LOADING, knownAmount(62.5, 100, 'bytes'))
    await w.until(60_000)
    const { data } = await w.h.cli(['status', '--json'])
    read.push(data.job.progress, readJob(home, 'start').progress)
    tell('unpacking Kovo image 2 of 2 (505 MB)', null)
    await w.until(5000)
  }
  const out = await w.open()
  assert.equal(out.code, 0, w.screen.shown().join('\n'))
  assert.deepEqual(read, [
    {
      ...{ label: LOADING, step: 2, total: 3 },
      amount: { done: 62.5, total: 100, unit: 'bytes', percent: 62 },
    },
    { label: LOADING, step: 2, total: 3, amount: { done: 62.5, total: 100, unit: 'bytes' } },
  ])
  const living = w.frames.map(lines => lines.at(-1))
  assert.ok(
    living.some(line => /^ {7}\S \[#{10}-{6}\] 62% {2}\d+ s {2}loading Kovo image/.test(line)),
    living.join('\n'),
  )
  assert.ok(living.some(line => /^ {7}\S {2}1 min \d+ s {2}unpacking Kovo image 2 of 2/.test(line)))
  const list = w.screen.shown().filter(line => line.includes('/7]'))
  assert.deepEqual(
    list.map(line => line.replace(/ - .*/, '')),
    [
      '    ok [1/7] Checking this computer',
      '    ok [2/7] Preparing the sandbox',
      '    ok [3/7] Starting Kovo',
      '    ok [6/7] Starting the app in the lab',
      '    ok [7/7] Finishing setup',
    ],
  )
  assert.match(list[2], / - 1 min \d+ s$/)
  assert.equal(w.screen.cursor(), true)
  t.diagnostic(w.screen.shown().join('\n'))
})

test('a lab that takes longer than one look at its job stays one step', async t => {
  const w = setupWindow(t)
  const { labBoot } = w.h.setup
  w.h.setup.labBoot = async (ctx, input) => {
    input.onProgress({ label: 'building web', step: 2, total: 6 })
    await w.until(80_000)
    return labBoot(ctx, input)
  }
  const out = await w.open()
  assert.equal(out.code, 0, w.screen.shown().join('\n'))
  const lab = w.screen.shown().filter(line => line.includes('[6/7]'))
  assert.equal(lab.length, 1, lab.join('\n'))
  assert.match(lab[0], / - 1 min \d+ s$/)
  assert.ok(w.frames.some(lines => /^ {7}\S {2}1 min \d+ s {2}building web$/.test(lines.at(-1))))
})

/** The steps on the screen, in the order they are listed. */
const listedSteps = lines => lines.flatMap(line => /\[(\d)\/7\]/.exec(line)?.[1] ?? [])

test('a server that restarts for local labs is told under the lab step, and no step comes back', async t => {
  const w = setupWindow(t)
  const { labBoot } = w.h.setup
  let up = true
  w.h.setup.checkHealth = async () => ({ ok: up, status: up ? 200 : 0 })
  w.h.setup.loadImages = async (_ctx, _home, tell) => {
    if (up) return
    tell(LOADING, null)
    await w.until(5000)
  }
  w.h.setup.enableLocalLab = async () => {
    up = false
    await w.until(80_000)
    up = true
    return { kind: 'enabled' }
  }
  w.h.setup.labBoot = async (ctx, input) => {
    input.onProgress({ label: 'connecting Kovo to the lab', step: 4, total: 6 })
    assert.deepEqual(await input.enableLocalLab(), { kind: 'enabled' })
    input.onProgress({ label: 'waiting for the app', step: 5, total: 6 })
    await w.until(5000)
    return labBoot(ctx, input)
  }
  const out = await w.open()
  assert.equal(out.code, 0, w.screen.shown().join('\n'))
  for (const lines of [...w.frames, w.screen.shown()]) {
    const steps = listedSteps(lines)
    assert.deepEqual(steps, [...new Set(steps)].sort(), lines.join('\n'))
  }
  assert.deepEqual(listedSteps(w.screen.shown()), ['1', '2', '3', '6', '7'])
  assert.doesNotMatch(w.screen.shown().join('\n'), /not finished yet/)
  const said = text =>
    w.frames.some(lines => /\[6\/7\]/.test(lines.at(-2)) && lines.at(-1).endsWith(text))
  assert.ok(said('restarting Kovo to switch on local labs'), w.frames.at(-1).join('\n'))
  assert.ok(said(`Starting Kovo again: ${LOADING}`))
  assert.ok(said('waiting for the app'))
})

test('a step that fails says so in its own line, and the reason follows under it', async t => {
  const w = setupWindow(t, { columns: 60 })
  w.h.setup.startStack = async () => {
    await w.until(3000)
    throw new Error('port 8000 is in use')
  }
  const out = await w.open()
  assert.notEqual(out.code, 0)
  const shown = w.screen.shown()
  const at = shown.findIndex(line =>
    /^ {4}x {2}\[3\/7\] Starting Kovo - failed after \d+ s$/.test(line),
  )
  assert.ok(at > 0, shown.join('\n'))
  assert.match(shown.slice(at + 1).join(' '), /port 8000 is in use/)
  assert.ok(shown.every(line => line.length < 60))
  assert.equal(w.screen.cursor(), true)
})

// ---- `kovo lab boot`

/** `kovo lab boot` over a clock that runs only while it waits, in a terminal or for an agent. `boot` is the work of its job. */
function labTerminal(t, boot) {
  const h = harness(t)
  const file = join(h.repo, '.kovo', 'lab.compose.yml')
  mkdirSync(dirname(file))
  writeFileSync(file, 'services: {}\n')
  writeFileSync(join(h.repo, '.kovo', 'lab.json'), '{}\n')
  let now = Date.now()
  let asked = 0
  const starts = []
  let over = false
  t.after(() => (over = true))
  const until = async ms => {
    const end = now + ms
    while (now < end && !over) await new Promise(resolve => setImmediate(resolve))
  }
  const { labBoot } = h.setup
  Object.assign(h.setup, {
    labBoot: async (ctx, input) => {
      starts.push(input.composeFile)
      return boot({ ...input, until, healthy: () => labBoot(ctx, input) })
    },
    askLabVendors: async () => void (asked += 1),
    spawnJob: (ctx, deps) => async (home, name, task, startedAt) => {
      void runJobTask(ctx, home, name, task, deps, startedAt)
      return process.pid
    },
  })
  const sleep = async ms => {
    now += ms
    await filesDone()
  }
  const run = (...args) => h.cli(['lab', 'boot', ...args], { now: () => now, sleep })
  return { h, run, until, sleep, now: () => now, starts, asked: () => asked }
}

const longBoot = async ({ onProgress, until, healthy }) => {
  onProgress({ label: 'building web', step: 2, total: 6 })
  await until(40_000)
  onProgress({ label: 'waiting for the app', step: 5, total: 6 })
  await until(30_000)
  return healthy()
}

test('a lab boot in a terminal waits for as long as the boot takes, with the progress lines of setup', async t => {
  const lab = labTerminal(t, longBoot)
  const out = await lab.run()
  assert.equal(out.code, 0, out.stderr)
  assert.match(
    out.stderr,
    /^\[kovo\] Starting the app in the lab \(typically a few minutes\)\n {3}building web\n {3}waiting for the app\nok \[kovo\] Starting the app in the lab - 1 min \d+ s\n$/,
  )
  assert.match(out.stdout, /^The lab is healthy and Kovo reaches it at http:\/\/web:3000\./)
  assert.doesNotMatch(out.stdout + out.stderr, /in progress|Check again|--json/)
  assert.deepEqual([lab.starts.length, lab.asked()], [1, 1])
})

test('Ctrl+C in a lab boot names the command for that very lab, also from another folder', async t => {
  let ready = () => {}
  const isBuilding = new Promise(resolve => (ready = resolve))
  const lab = labTerminal(t, async ({ onProgress, until, healthy }) => {
    onProgress({ label: 'building web', step: 2, total: 6 })
    await until(5_000)
    ready()
    await until(5_000)
    return healthy()
  })
  // The signal would end this process, and the test runner listens to it too.
  const { kill } = process
  t.mock.method(process, 'kill', (pid, signal) =>
    signal === 'SIGINT' ? true : kill.call(process, pid, signal),
  )
  const others = process.listeners('SIGINT')
  void isBuilding.then(() => {
    for (const listener of process.listeners('SIGINT'))
      if (!others.includes(listener)) listener('SIGINT')
  })
  const { repo } = lab.h
  const { stderr } = await lab.h.cli(['lab', 'boot', '--repo', repo], {
    ...{ now: lab.now, sleep: lab.sleep, cwd: dirname(repo) },
  })
  const again = `Run \`kovo lab boot --repo ${repo}\` to watch it again.`
  assert.ok(stderr.includes(`goes on with this in the background. ${again}`), stderr)
})

test('with --json a lab boot reports the job as before, and never waits for it', async t => {
  const lab = labTerminal(t, longBoot)
  const { envelope } = await lab.run('--json')
  const { startedAt } = envelope.data.job
  assert.deepEqual(
    { ...envelope, telemetry: null },
    {
      ...{ schemaVersion: 'kovo.agent/v1', command: 'lab boot', status: 'ok', exitCode: 0 },
      data: {
        job: {
          kind: 'running',
          progress: { label: 'building web', step: 2, total: 6 },
          startedAt,
        },
        source: { kind: 'not_copied' },
        labRepo: { source: 'cwd', path: lab.h.repo },
        message:
          'Lab boot in progress: building web (step 2 of 6). Run `kovo wait --json`, in the background if your tool ' +
          'can do that and tells you when it ends (Claude Code: `run_in_background`): it ends as soon as there is something for you to do. If your tool comes back while it still runs, do not end your turn: wait on it ' +
          `again, until it ends. Lab folder: ${lab.h.repo}.`,
      },
      warnings: [],
      remediation: [
        {
          code: 'next_step',
          message: 'Wait until it is over or needs you',
          command: 'kovo wait --json',
        },
      ],
      telemetry: null,
    },
  )
  assert.equal(lab.asked(), 0)
  // A person who looks at the same boot joins it.
  const out = await lab.run()
  assert.equal(out.code, 0, out.stderr)
  assert.match(out.stdout, /^The lab is healthy/)
  assert.equal(lab.starts.length, 1)
})

test('a lab boot that fails in a terminal ends its line, then the logs and the reason follow', async t => {
  const lab = labTerminal(t, async ({ until }) => {
    await until(30_000)
    return {
      ...{ kind: 'failed', stage: 'health', fixBy: 'compose_file', hint: 'web never answered.' },
      services: [{ name: 'web', healthy: false, logTail: ['cannot find module'] }],
      ...{ blockedHosts: [], baseImageRegistries: [], credentialChecks: [], fixes: [] },
      buildHosts: { kind: 'not_built' },
    }
  })
  const out = await lab.run()
  assert.equal(out.code, 5, out.stderr)
  assert.match(
    out.stderr,
    /\nx \[kovo\] Starting the app in the lab - failed after 3\d s\n {2}web: cannot find module\nweb never answered\./,
  )
  assert.match(out.stderr, /\(kovo lab boot --repo [^)]*\)\n$/)
  assert.doesNotMatch(out.stderr, /--json/)
  assert.equal(lab.starts.length, 1)
})

test('a lab boot in a terminal first waits for a restore at work, which an agent only hears of', async t => {
  const lab = labTerminal(t, ({ healthy }) => healthy())
  const name = labJobName(lab.h.repo)
  const task = { kind: 'lab_restore', repo: lab.h.repo, sameApp: null }
  const owner = {
    ...{ schema: 'kovo.job/v1', pid: process.pid, identity: identityOf(process.pid), task },
    startedAt: Date.now(),
  }
  const progress = { label: 'starting the containers', step: 1, total: null }
  publishJob(lab.h.home, name, { ...owner, kind: 'running', progress })
  const agent = await lab.run('--json')
  assert.match(agent.data.message, /^Lab boot in progress: starting the containers/)
  const person = lab.run()
  await Promise.race([lab.until(60_000), person])
  const result = { kind: 'error', reason: 'the restore failed', fixes: [] }
  publishJob(lab.h.home, name, { ...owner, kind: 'finished', result })
  const out = await person
  assert.equal(out.code, 0, out.stderr)
  assert.match(out.stderr, /\n {3}starting the containers\n/)
  assert.match(out.stdout, /^The lab is healthy/)
  assert.equal(lab.starts.length, 1)
})
