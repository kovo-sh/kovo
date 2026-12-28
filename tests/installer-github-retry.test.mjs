// What the installers and `kovo upgrade` do when GitHub is down for a moment, limits requests or drops the connection.
// The real install/install.sh runs against a 127.0.0.1 server with a temp HOME; its pauses are shortened, never skipped.
// install/install.ps1 embeds the same Node script, which runs here on its own: no Windows PowerShell is started.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { delimiter, dirname, join, resolve } from 'node:path'
import { after, before, describe, test } from 'node:test'

import { cmdUpgrade } from '../packages/cli/src/stack-upgrade.mjs'
import { createContext } from '../packages/cli/src/util.mjs'
import { spawnAsync } from './helpers/spawn-async.ts'

const ROOT = resolve(import.meta.dirname, '..')
const INSTALL_SH = join(ROOT, 'install', 'install.sh')
const WINDOWS = readFileSync(join(ROOT, 'install', 'install.ps1'), 'utf8').replaceAll('\r\n', '\n')
const OUTAGE_PAGE = `<!DOCTYPE html>\n<html><body>${'<p>Unicorn!</p>\n'.repeat(50)}</body></html>`
const RETRY_LINE = /has a problem \(.*\); trying again/g
/** Milliseconds that stand for one second of the installers' pauses. */
const SECOND_MS = 20

const skip =
  process.platform === 'win32'
    ? 'install.sh is POSIX-only'
    : process.getuid?.() === 0
      ? 'the installer refuses to run as root'
      : false

const sha = label => createHash('sha1').update(label).digest('hex')

/** @typedef {{ status: number, headers?: Record<string, string>, body?: string } | 'drop' | 'drop midway'} Fault */
/** @typedef {'commits' | 'tag' | 'token' | 'manifest' | 'source'} Call */

let dir
let base
let sourceTarball
const cases = new Map()

/** Which of the installer's GitHub and ghcr.io calls a request is. @returns {Call} */
function callOf(path) {
  if (path.startsWith('github/repos/kovo-sh/kovo/commits')) return 'commits'
  if (path.startsWith('github/repos/kovo-sh/kovo/git/ref/tags/')) return 'tag'
  if (path.startsWith('ghcr/token')) return 'token'
  if (path.startsWith('ghcr/v2/')) return 'manifest'
  if (path.startsWith('codeload/')) return 'source'
  return assert.fail(`unexpected request ${path}`)
}

function answer(c, call, url, res) {
  const json = (body, status = 200) => {
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(body))
  }
  switch (call) {
    case 'commits': {
      const start = url.searchParams.get('sha')
      const at = start === c.ref ? 0 : c.log.indexOf(start)
      const page = c.log.slice(at, at + Number(url.searchParams.get('per_page')))
      return json(
        page.map((id, i) => ({
          sha: id,
          parents: c.log.slice(at + i + 1, at + i + 2).map(p => ({ sha: p })),
        })),
      )
    }
    case 'tag':
      return json({ message: 'Not Found' }, 404)
    case 'token':
      return json({ token: 'anonymous' })
    case 'manifest':
      return json(
        {},
        c.log.slice(c.unpublished).some(id => url.pathname.endsWith(`sha-${id.slice(0, 7)}`))
          ? 200
          : 404,
      )
    case 'source':
      return res.end(sourceTarball)
    default:
      return assert.fail(call)
  }
}

const server = createServer((req, res) => {
  const url = new URL(req.url ?? '/', base)
  const [, scope, ...rest] = url.pathname.split('/')
  const c = cases.get(scope)
  const call = callOf(rest.join('/'))
  c.requests.push({ call, url, at: performance.now() })
  const faults = c.faults[call] ?? []
  const fault = faults.length > 1 || c.recovers ? faults.shift() : faults[0]
  if (fault === undefined) return answer(c, call, url, res)
  if (fault === 'drop') return res.destroy()
  if (fault === 'drop midway') {
    res.writeHead(200, { 'content-length': '100000' })
    res.write('[{"sha":', () => res.destroy())
    return
  }
  res.writeHead(fault.status, { 'content-type': 'text/html', ...fault.headers })
  res.end(fault.body ?? OUTAGE_PAGE)
})

/**
 * One computer and its GitHub. `faults` are the first answers of each call; unless `recovers`, the last one stays.
 * @param {{ ref?: string, commits?: number, unpublished?: number, recovers?: boolean,
 *   faults?: Partial<Record<Call, Fault[]>> }} [github] `unpublished`: how many of the newest commits have no images yet
 */
function computer({
  ref = 'main',
  commits = 60,
  unpublished = 0,
  recovers = true,
  faults = {},
} = {}) {
  const scope = `c${cases.size}`
  const home = join(dir, scope)
  mkdirSync(home)
  const log = Array.from({ length: commits }, (_, i) => sha(`${scope}-${i}`))
  const c = { ref, log, unpublished, recovers, faults, requests: [] }
  cases.set(scope, c)
  const urls = [`${base}/${scope}/github`, `${base}/${scope}/ghcr`]
  const env = {
    PATH: `${dirname(process.execPath)}${delimiter}${process.env.PATH}`,
    KOVO_INSTALL_TEST_SECOND_MS: String(SECOND_MS),
  }
  return {
    home,
    log,
    requests: call => c.requests.filter(r => r.call === call),
    meta: () => JSON.parse(readFileSync(join(home, '.kovo', 'cli', 'install.json'), 'utf8')),
    install: t =>
      spawnAsync(t, 'sh', [INSTALL_SH, '--no-setup'], {
        cwd: home,
        env: {
          ...env,
          HOME: home,
          SHELL: '/bin/sh',
          KOVO_INSTALL_REF: ref,
          KOVO_INSTALL_TEST_CLI_BASE_URL: `${base}/${scope}/codeload`,
          KOVO_INSTALL_TEST_GITHUB_API_URL: urls[0],
          KOVO_INSTALL_TEST_GHCR_URL: urls[1],
        },
        signal: t.signal,
      }),
    /** The Node script install.ps1 embeds, called with the arguments install.ps1 gives it. */
    windows(t, command) {
      const script = join(home, 'pick-commit.mjs')
      writeFileSync(script, /\$pickJs = @'\n([\s\S]*?\n)'@\n/.exec(WINDOWS)?.[1] ?? assert.fail())
      const zip = `${base}/${scope}/codeload/kovo-sh/kovo/zip/${log[0]}`
      const args =
        command === 'pick'
          ? ['pick', ref, 'kovo-sh/kovo', ...urls, '50']
          : ['download', zip, join(home, 'kovo-src.zip')]
      return spawnAsync(t, process.execPath, [script, ...args], {
        cwd: home,
        env,
        signal: t.signal,
      })
    },
  }
}

const down = status => ({ status })
const retryLines = res => res.stderr.match(RETRY_LINE) ?? []
function assertStopped(res, c) {
  assert.equal(res.status, 1, res.stderr)
  assert.doesNotMatch(res.stderr, /<|Unicorn/)
  assert.deepEqual(readdirSync(c.home), [], 'nothing is left behind')
}

describe('install.sh and a GitHub that has a problem', { skip, concurrency: true }, () => {
  before(async () => {
    dir = mkdtempSync(join(tmpdir(), 'kovo-github-retry-'))
    cpSync(join(ROOT, 'packages', 'cli'), join(dir, 'src', 'kovo-main', 'packages', 'cli'), {
      recursive: true,
    })
    const tar = spawnSync('tar', [
      '-czf',
      join(dir, 'source.tgz'),
      '-C',
      join(dir, 'src'),
      'kovo-main',
    ])
    assert.equal(tar.status, 0, String(tar.stderr))
    sourceTarball = readFileSync(join(dir, 'source.tgz'))
    await new Promise(ok => server.listen(0, '127.0.0.1', () => ok(undefined)))
    const address = server.address()
    assert.ok(address && typeof address === 'object')
    base = `http://127.0.0.1:${address.port}`
  })
  after(async () => {
    server.closeAllConnections()
    await new Promise(ok => server.close(ok))
    rmSync(dir, { recursive: true, force: true })
  })

  test('HTTP 504 twice, then a good answer: one line about it, and Kovo is installed', async t => {
    const c = computer({ faults: { commits: [down(504), down(504)] } })
    const res = await c.install(t)
    assert.equal(res.status, 0, res.stderr)
    assert.deepEqual(retryLines(res), ['has a problem (HTTP 504); trying again'])
    assert.doesNotMatch(res.stderr, /</)
    assert.equal(c.meta().commit, c.log[0])
    const lists = c.requests('commits')
    assert.deepEqual(
      lists.map(r => r.url.searchParams.get('per_page')),
      ['10', '10', '10'],
    )
  })

  test('HTTP 504 every time: growing pauses, then the status and what to do, never the page', async t => {
    const c = computer({ recovers: false, faults: { commits: [down(504)] } })
    const res = await c.install(t)
    assertStopped(res, c)
    assert.equal(retryLines(res).length, 1)
    assert.ok(
      res.stderr.endsWith(
        'kovo-install: error: GitHub could not list the commits of main in kovo-sh/kovo (HTTP 504). ' +
          'Wait a minute, then run the same line again.\n',
      ),
      res.stderr,
    )
    const at = c.requests('commits').map(r => r.at)
    assert.equal(at.length, 4)
    for (const [i, seconds] of [2, 4, 8].entries()) {
      // A timer may fire up to 1 ms early on this clock.
      assert.ok(
        at[i + 1] - at[i] >= seconds * SECOND_MS - 1,
        `pause ${i} is ${at[i + 1] - at[i]} ms`,
      )
    }
  })

  test('HTTP 403 and 429 are asked once, and say when to run it again', async t => {
    const inTenMinutes = Math.floor(Date.now() / 1000) + 600
    const quota = { 'x-ratelimit-remaining': '0', 'x-ratelimit-reset': String(inTenMinutes) }
    const clock = String.raw`after \d\d:\d\d \(in (10|9) minutes\)\.\n$`
    for (const [fault, end] of [
      [{ status: 403, headers: quota, body: '{"message":"API rate limit exceeded"}' }, clock],
      [{ status: 429, headers: { 'retry-after': '600' } }, clock],
      // Quota left: this reset time says nothing about the limit that was hit.
      [
        { status: 403, headers: { ...quota, 'x-ratelimit-remaining': '9' } },
        String.raw`Wait a minute, then run the same line again\.\n$`,
      ],
    ]) {
      const c = computer({ recovers: false, faults: { commits: [fault] } })
      const res = await c.install(t)
      assertStopped(res, c)
      assert.match(
        res.stderr,
        new RegExp(
          `GitHub limits how many requests it takes from this network \\(HTTP ${fault.status}`,
        ),
      )
      assert.match(res.stderr, new RegExp(end))
      assert.equal(res.stderr.includes('API rate limit exceeded'), 'body' in fault)
      assert.equal(c.requests('commits').length, 1)
    }
  })

  test('a dropped connection is tried again, also in the middle of the answer', async t => {
    const c = computer({
      faults: { commits: ['drop', 'drop midway'], source: ['drop midway', down(502)] },
    })
    const res = await c.install(t)
    assert.equal(res.status, 0, res.stderr)
    assert.equal(
      retryLines(res).length,
      2,
      `one line for the list, one for the download: ${res.stderr}`,
    )
    assert.equal(c.meta().commit, c.log[0])
    assert.equal(c.requests('source').length, 3)
    assert.ok(existsSync(join(c.home, '.kovo', 'cli', 'bin', 'kovo.mjs')))
  })

  test('a connection that always drops ends with the reason and what to do', async t => {
    const c = computer({ recovers: false, faults: { commits: ['drop'] } })
    const res = await c.install(t)
    assertStopped(res, c)
    assert.match(
      res.stderr,
      /\(no answer from http:\/\/127\.0\.0\.1:\d+: .+\)\. Check your internet connection\. Wait a minute, then run the same line again\.\n$/,
    )
  })

  test('the newest commits have no images: the next, longer lists are asked for only then', async t => {
    const c = computer({ unpublished: 41 })
    const res = await c.install(t)
    assert.equal(res.status, 0, res.stderr)
    assert.equal(c.meta().commit, c.log[41])
    assert.deepEqual(
      c
        .requests('commits')
        .map(r => [r.url.searchParams.get('sha'), r.url.searchParams.get('per_page')]),
      [
        ['main', '10'],
        [c.log[10], '30'],
        [c.log[40], '90'],
      ],
    )
  })

  test('the tag lookup, the ghcr.io calls and the source download follow the same rule', async t => {
    const faults = {
      tag: [down(500)],
      token: [down(503)],
      manifest: [down(502), 'drop'],
      source: [down(504)],
    }
    const c = computer({ ref: 'some-branch', faults })
    const res = await c.install(t)
    assert.equal(res.status, 0, res.stderr)
    assert.equal(
      retryLines(res).length,
      3,
      `one line for GitHub, one for ghcr.io, one for the download: ${res.stderr}`,
    )

    const gone = computer({ recovers: false, faults: { source: [down(504)] } })
    const stopped = await gone.install(t)
    assertStopped(stopped, gone)
    assert.match(
      stopped.stderr,
      /error: could not download \S+ \(HTTP 504\)\. Wait a minute, then run the same line again\.\n$/,
    )
  })

  test('the script install.ps1 embeds: a short outage is passed, a long one ends with the short message', async t => {
    const c = computer({
      faults: { commits: [down(504), 'drop'], source: ['drop midway', down(504)] },
    })
    const [pick, download] = [await c.windows(t, 'pick'), await c.windows(t, 'download')]
    assert.equal(pick.status, 0, pick.stderr)
    assert.equal(pick.stdout.split('\n')[0], c.log[0])
    assert.equal(download.status, 0, download.stderr)
    assert.deepEqual(readFileSync(join(c.home, 'kovo-src.zip')), sourceTarball)

    const gone = computer({ recovers: false, faults: { commits: [down(504)] } })
    const stopped = await gone.windows(t, 'pick')
    assert.equal(stopped.status, 1)
    assert.match(stopped.stderr, /\(HTTP 504\)\. Wait a minute, then run the same line again\.\n$/)
    assert.doesNotMatch(stopped.stderr, /</)
  })
})

test('install.ps1 sends every GitHub call through the embedded script', () => {
  assert.match(
    WINDOWS,
    /Invoke-Picker @\('pick', \$ref, \$GithubRepo, \$GithubApiUrl, \$GhcrUrl, \$ImageWalkMaxCommits\)/,
  )
  assert.match(
    WINDOWS,
    /Invoke-Picker @\('download', "\$CliBaseUrl\/\$GithubRepo\/zip\/\$commit", \$srcZip\)/,
  )
  for (const line of WINDOWS.split('\n').filter(
    l => /Invoke-(WebRequest|RestMethod) /.test(l) && !l.includes('#'),
  )) {
    assert.match(line, /\$NodeBaseUrl|\$distTagsUrl/)
  }
})

test('kovo upgrade tries an outage again, names a rate limit, and never prints the page', async t => {
  const home = mkdtempSync(join(tmpdir(), 'kovo-upgrade-retry-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const commit = 'a'.repeat(40)
  const upgrade = async (...answers) => {
    const pauses = []
    let [stdout, stderr] = ['', '']
    const base = createContext({
      env: {},
      homedir: home,
      platform: 'linux',
      runner: async () => assert.fail('an upgrade of a git install starts no process'),
      request: async () => {
        const next = answers.length > 1 ? answers.shift() : answers[0]
        if (next instanceof Error) throw next
        return next
      },
      sleep: async ms => void pauses.push(ms),
      stdout: text => (stdout += text),
      stderr: text => (stderr += text),
    })
    const server = { kind: 'exact', imageTag: 'sha-aaaaaaa' }
    const ctx = {
      ...base,
      installSource: () => ({ kind: 'installed', ref: 'main', commit, server, behind: null }),
    }
    const outcome = await cmdUpgrade(ctx, { dir: home }).then(
      () => stdout,
      error => error.message,
    )
    assert.doesNotMatch(outcome + stderr, /</)
    return { outcome, stderr, pauses }
  }
  const page = { status: 504, headers: {}, text: OUTAGE_PAGE }

  const back = await upgrade(page, new Error('socket hang up'), {
    status: 200,
    headers: {},
    text: commit,
  })
  assert.match(back.outcome, /^Nothing to upgrade/)
  assert.deepEqual(back.pauses, [2_000, 4_000])
  assert.equal(back.stderr.match(/Trying again/g)?.length, 1)

  const gone = await upgrade(page)
  assert.match(gone.outcome, /GitHub has a problem \(HTTP 504\)\. Wait a minute, then try again\.$/)
  assert.deepEqual(gone.pauses, [2_000, 4_000, 8_000])

  const limited = await upgrade({
    status: 403,
    headers: { 'retry-after': '120' },
    text: OUTAGE_PAGE,
  })
  assert.match(
    limited.outcome,
    /GitHub limits requests from this network \(HTTP 403\)\. Try again in 2 minutes\.$/,
  )
  assert.deepEqual(limited.pauses, [])
})
