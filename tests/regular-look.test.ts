/**
 * `scripts/regular-look.mts`, run for real on small stand-in scripts in a temporary folder with its own state dir and
 * backlog: what each outcome of a look files, that a known finding is never filed twice, and when "not checked" becomes an
 * item. `--on-pool` drives the real pool scheduler over loopback ssh / scp shims (the "node" is a clone under a fake HOME).
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import http from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'
import { IDLE_PROBE, probeFixture } from './helpers/pool-probe-fixture.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO = resolve(import.meta.dirname, '..')
const CLI = join(REPO, 'scripts/regular-look.mts')
const BACKLOG_CLI = join(REPO, 'scripts/coord-backlog.mts')
const SCRIPT = 'scripts/stand-in.mts'
interface Row {
  readonly id: string
  readonly ref: string
  readonly summary: string
  readonly status: string
  readonly claimedBy: string
}
const MON_1 = '2027-01-04T12:00:05.000Z'
/** A second earlier in its minute than the week before. */
const MON_2 = '2027-01-11T12:00:04.000Z'
const MON_3 = '2027-01-18T12:00:04.000Z'
const MON_4 = '2027-01-25T12:00:04.000Z'
const A = { kind: 'notice', package: 'a', versions: { ours: '1', theirs: '2' } }
const A_OTHER_KEY_ORDER = { versions: { theirs: '2', ours: '1' }, package: 'a', kind: 'notice' }
const B = { kind: 'notice', package: 'b', versions: { ours: '1', theirs: '2' } }

const put = (path: string, text: string, mode = 0o644): void => {
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, text, { mode })
}
const answers = (code: number, stdout: string, stderr = 'a summary\n'): string =>
  `process.stdout.write(${JSON.stringify(stdout)})\nprocess.stderr.write(${JSON.stringify(stderr)})\n` +
  `process.exitCode = ${code}\n`
const finds = (...findings: unknown[]): string =>
  answers(1, JSON.stringify({ ok: false, findings, notChecked: [] }, null, 2))
const NOTHING = answers(0, JSON.stringify({ ok: true, findings: [] }))
const UNREADABLE = answers(2, '', 'cannot read https://vendor.test\n')

function host(t: TestContext, extraEnv: (root: string) => Record<string, string> = () => ({})) {
  const root = mkdtempSync(join(tmpdir(), 'regular-look-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  mkdirSync(repo)
  const env = hermeticHostEnv(root, extraEnv(root))
  const backlog = join(root, 'state', 'coord-backlog.jsonl')
  return {
    root,
    repo,
    env,
    backlog,
    rows: () =>
      (existsSync(backlog) ? readFileSync(backlog, 'utf8') : '')
        .split('\n')
        .filter(Boolean)
        .map(line => JSON.parse(line) as Row),
    /** One look at `now` with this stand-in for the script. */
    look: async (now: string, script: string, ...flags: string[]) => {
      put(join(repo, SCRIPT), script)
      // An absolute path, as the timer gives it.
      const args = [CLI, '--owner', 'room-a', '--now', now, ...flags, join(repo, SCRIPT)]
      return spawnAsync(t, process.execPath, args, { cwd: repo, env, signal: t.signal })
    },
  }
}

describe('regular-look', { concurrency: true }, () => {
  test('nothing to report files nothing', async t => {
    const h = host(t)
    const run = await h.look(MON_1, NOTHING)
    assert.equal(run.status, 0, run.stderr)
    assert.match(run.stdout, /nothing to report/)
    assert.match(run.stderr, /a summary/)
    assert.equal(existsSync(h.backlog), false)
  })

  test('a finding opens one item, claimed by the owner, and not again once it is done', async t => {
    const h = host(t)
    const first = await h.look(MON_1, finds(A))
    assert.equal(first.status, 0, first.stderr)
    assert.match(first.stderr, /a summary/, "the script's stderr reaches the journal")
    const [row, ...others] = h.rows()
    assert.deepEqual(others, [])
    const { id, ref, summary, ...rest } = row!
    assert.deepEqual(rest, {
      source: 'regular-look',
      track: 'infra',
      priority: 'p2',
      urgency: 'pull',
      files: [SCRIPT],
      status: 'claimed',
      claimedBy: 'room-a',
      createdAt: MON_1,
      updatedAt: MON_1,
    })
    assert.ok(ref)
    assert.ok(summary.startsWith(`The regular look ${SCRIPT} has something to report.`))
    assert.ok(summary.endsWith(JSON.stringify({ ok: false, findings: [A], notChecked: [] })))
    assert.match(first.stdout, new RegExp(`filed ${id} for room-a`))

    const before = readFileSync(h.backlog, 'utf8')
    // Another key order, and a source that was not read this time: the same finding.
    const again = JSON.stringify({ findings: [A_OTHER_KEY_ORDER], notChecked: [{ source: 'x' }] })
    const second = await h.look(MON_2, answers(1, again))
    assert.equal(second.status, 0, second.stderr)
    assert.match(second.stdout, new RegExp(`known already \\(${id}\\)`))
    assert.equal(readFileSync(h.backlog, 'utf8'), before)

    // The owner closes it the usual way.
    const options = { cwd: h.repo, env: h.env, signal: t.signal }
    const done = await spawnAsync(t, process.execPath, [BACKLOG_CLI, 'done', id], options)
    assert.equal(done.status, 0, done.stderr)
    const third = await h.look(MON_3, finds(A))
    assert.match(third.stdout, /known already/)
    assert.deepEqual(
      h.rows().map(r => r.status),
      ['done'],
    )
  })

  test('a new finding beside a known one opens one item that names the new one', async t => {
    const h = host(t)
    await h.look(MON_1, finds(A))
    const run = await h.look(MON_2, finds(A, B))
    assert.equal(run.status, 0, run.stderr)
    const [first, second, ...others] = h.rows()
    assert.deepEqual(others, [])
    assert.ok(second!.summary.includes(`beside what ${first!.id} names: ${JSON.stringify([B])}.`))
    assert.equal(second!.claimedBy, 'room-a')
    // Both are known now, together, alone and in the other order.
    for (const script of [finds(B, A), finds(B), finds(A)])
      assert.match((await h.look(MON_3, script)).stdout, /known already/)
    assert.equal(h.rows().length, 2)
  })

  test('not checked: nothing the first time or the same day, one item a week later, no more after that', async t => {
    const h = host(t)
    const first = await h.look(MON_1, UNREADABLE)
    assert.equal(first.status, 0, first.stderr)
    assert.match(first.stdout, /first week not checked/)
    assert.match((await h.look('2027-01-04T13:00:00.000Z', UNREADABLE)).stdout, /first week/)
    assert.equal(existsSync(h.backlog), false)

    const second = await h.look(MON_2, UNREADABLE)
    assert.equal(second.status, 0, second.stderr)
    const [row] = h.rows()
    assert.match(second.stdout, new RegExp(`filed ${row!.id} for room-a`))
    assert.match(row!.summary, /could not be checked.*exit 2: cannot read https:\/\/vendor\.test$/)
    assert.deepEqual([row!.status, row!.claimedBy], ['claimed', 'room-a'])

    for (const now of [MON_3, MON_4])
      assert.match(
        (await h.look(now, UNREADABLE)).stdout,
        new RegExp(`known already \\(${row!.id}`),
      )
    assert.equal(h.rows().length, 1)
  })

  for (const [name, good, filed] of [
    ['with nothing to report', NOTHING, 0],
    ['with a finding', finds(A), 1],
  ] as const)
    test(`a look ${name} in between ends the streak`, async t => {
      const h = host(t)
      await h.look(MON_1, UNREADABLE)
      await h.look(MON_2, good)
      assert.match((await h.look(MON_3, UNREADABLE)).stdout, /first week not checked/)
      assert.equal(h.rows().length, filed)
      await h.look(MON_4, UNREADABLE)
      assert.equal(h.rows().length, filed + 1, 'the new streak has its own item')
    })

  test('a source that is never read gets its item while a finding of another one stays known', async t => {
    // The real pin check: Neon names a newer version every week, npm's list of notices is a 404.
    const server = http.createServer((req, res) => {
      const neon = req.url?.endsWith('/CHANGELOG.md') === true
      res.writeHead(neon ? 200 : 404)
      res.end(neon ? '## 1.0.0\n\n- Raise Better Auth to 999.0.0.\n' : '')
    })
    await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
    t.after(() => {
      server.closeAllConnections()
      server.close()
    })
    const mirror = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
    const pinCheck = JSON.stringify(join(REPO, 'scripts/lab-neon-pin-drift.mts'))
    const script = `process.argv.push('--mirror', '${mirror}')\nawait import(${pinCheck})\n`

    const h = host(t)
    const first = await h.look(MON_1, script)
    assert.equal(first.status, 0, first.stderr)
    const second = await h.look(MON_2, script)
    assert.equal(second.status, 0, second.stderr)
    const [finding, unread, ...others] = h.rows()
    assert.match(finding!.summary, /newer_at_neon/)
    assert.ok(unread, `no item says that npm is never read: ${second.stdout}`)
    assert.deepEqual(others, [])
    assert.match(first.stdout, /filed \S+ for room-a; first week not checked/)
    assert.match(unread.summary, /could not be checked in full.*registry\.npmjs\.org.*HTTP 404/)
    assert.match(
      second.stdout,
      new RegExp(`known already \\(${finding!.id}\\); filed ${unread.id} for room-a`),
    )

    assert.match((await h.look(MON_3, script)).stdout, new RegExp(`known already \\(${unread.id}`))
    assert.equal(h.rows().length, 2)
  })

  test('exit 0 with a source that was not read does not end the streak', async t => {
    const h = host(t)
    await h.look(MON_1, UNREADABLE)
    const partly = answers(0, JSON.stringify({ findings: [], notChecked: [{ source: 'x' }] }))
    const run = await h.look(MON_2, partly)
    assert.match(run.stdout, /nothing to report; filed/, run.stderr)
    assert.equal(h.rows().length, 1)
  })

  test('a crash, a signal and an answer nobody can read are "not checked"', async t => {
    const cases: [string, string, RegExp][] = [
      ['another exit', answers(3, JSON.stringify({ findings: [A] })), /exit 3/],
      ['a signal', "process.kill(process.pid, 'SIGKILL')\n", /ended by SIGKILL/],
      ['a crash', "throw new Error('boom')\n", /JSON cannot be read[\s\S]*boom/],
      ['exit 0 without JSON', answers(0, 'fine'), /JSON cannot be read/],
      ['no list', answers(1, '{"ok":false}'), /no list of findings/],
      ['notChecked is no list', answers(0, '{"findings":[],"notChecked":1}'), /is no list/],
      ['an empty list', answers(1, '{"findings":[]}'), /empty list/],
    ]
    await Promise.all(
      cases.map(async ([name, script, reason]) => {
        const h = host(t)
        const run = await h.look(MON_1, script)
        assert.equal(run.status, 0, `${name}: ${run.stderr}`)
        assert.match(run.stdout, /first week not checked/, name)
        assert.match(run.stderr, reason, name)
        assert.equal(existsSync(h.backlog), false, name)
      }),
    )
  })

  test('a backlog that cannot be written fails the run, and the next look files the finding', async t => {
    const h = host(t)
    mkdirSync(h.backlog) // a folder in the place of the file
    const run = await h.look(MON_1, finds(A))
    assert.equal(run.status, 1)
    assert.match(run.stderr, /could not file/)
    rmSync(h.backlog, { recursive: true })
    assert.equal((await h.look(MON_2, finds(A))).status, 0)
    assert.equal(h.rows().length, 1)
  })

  test('a call without an owner or a script below the folder is a usage error', async t => {
    const h = host(t)
    put(join(h.repo, SCRIPT), NOTHING)
    for (const args of [[SCRIPT], ['--owner', 'room-a'], ['--owner', 'room-a', CLI]]) {
      const options = { cwd: h.repo, env: h.env, signal: t.signal }
      const run = await spawnAsync(t, process.execPath, [CLI, ...args], options)
      assert.equal(run.status, 2, args.join(' '))
    }
  })
})

const NODE = 'kovo-worker-1'
const STRIP =
  'while [ $# -gt 0 ]; do case "$1" in -o) shift 2 ;; --) shift; break ;; -*) shift ;; *) break ;; esac; done'

/** A host whose `main` holds `landed` as the script, and one pool node behind ssh / scp shims; `gone`: ssh fails there. */
function poolHost(t: TestContext, landed: string, node: 'up' | 'gone') {
  const h = host(t, root => ({
    KOVO_SSH_BIN: join(root, 'bin/ssh'),
    KOVO_SCP_BIN: join(root, 'bin/scp'),
    KOVO_POOL_PROBE_FIXTURE: probeFixture({ [NODE]: IDLE_PROBE }),
    KOVO_POOL_DAEMON_PORT: '0',
    KOVO_POOL_LEASES_PATH: join(root, 'pool-leases.json'),
    KOVO_COMPUTE_POOL: JSON.stringify([{ name: 'local', disabled: true }, { name: NODE }]),
    KOVO_REMOTE_REPO_DIR: '~/guardian-lab/repo',
    PATH: `${join(root, 'bin')}:${process.env.PATH}`,
  }))
  const git = (cwd: string, ...args: string[]) =>
    execFileSync('git', args, { cwd, env: h.env, encoding: 'utf8' })
  put(join(h.repo, SCRIPT), landed)
  git(h.repo, 'init', '-q', '-b', 'main')
  git(h.repo, 'add', '-A')
  git(h.repo, 'commit', '-q', '-m', 'landed')
  const home = join(h.root, 'node-home')
  mkdirSync(join(home, 'guardian-lab'), { recursive: true })
  git(h.root, 'clone', '-q', h.repo, join(home, 'guardian-lab/repo'))
  const ssh =
    node === 'up'
      ? `${STRIP}\nshift\nHOME='${home}' exec /bin/sh -c "$*"`
      : 'echo lost >&2; exit 255'
  put(join(h.root, 'bin/ssh'), `#!/bin/sh\n${ssh}\n`, 0o755)
  const scp = `#!/usr/bin/env bash\nset -eu\n${STRIP}\ncp "\${1#*:}" "\${2#*:}"\n`
  put(join(h.root, 'bin/scp'), scp, 0o755)
  return h
}

describe('regular-look --on-pool', { concurrency: true }, () => {
  test('the answer of main on the node is filed, not the one of this checkout', async t => {
    const h = poolHost(t, finds(A), 'up')
    const run = await h.look(MON_1, NOTHING, '--on-pool')
    assert.equal(run.status, 0, run.stderr)
    assert.match(run.stderr, /a summary/)
    assert.equal(h.rows().length, 1, `${run.stdout}${run.stderr}`)
    assert.ok(
      h.rows()[0]!.summary.endsWith(JSON.stringify({ ok: false, findings: [A], notChecked: [] })),
    )
  })

  test('exit 0 and exit 2 come back as they are', async t => {
    const [nothing, unreadable] = await Promise.all(
      [NOTHING, UNREADABLE].map(s => poolHost(t, s, 'up').look(MON_1, finds(A), '--on-pool')),
    )
    assert.match(nothing!.stdout, /nothing to report/, nothing!.stderr)
    assert.match(unreadable!.stdout, /first week not checked/, unreadable!.stderr)
    assert.match(unreadable!.stderr, /not checked: exit 2: cannot read https:\/\/vendor\.test\n/)
  })

  test('a lost node is "not checked", never "nothing found"', async t => {
    const h = poolHost(t, NOTHING, 'gone')
    const run = await h.look(MON_1, NOTHING, '--on-pool')
    assert.equal(run.status, 0, run.stderr)
    assert.match(run.stdout, /first week not checked/)
    await h.look(MON_2, NOTHING, '--on-pool')
    assert.match(h.rows()[0]!.summary, /could not be checked.*no answer from a pool node/)
  })
})
