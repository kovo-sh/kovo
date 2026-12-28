// The one-time root script waits for the updates this computer is installing instead of failing on their lock, and the first
// `kovo lab boot` after `kovo lab down` boots. Commands are fakes in a temp dir: nothing is installed, no root, no Docker.
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { pathToFileURL } from 'node:url'
import { harness } from './helpers/cli-setup-harness.ts'

const CLI = resolve(import.meta.dirname, '..', 'packages', 'cli', 'src')
const load = file => import(pathToFileURL(join(CLI, file)).href)
const { linuxPaths } = await load('runtime/linux-host.mjs')
const { hostFixes, needsHuman } = await load('runtime/linux-root-fixes.mjs')
const jobs = await load('background-job.mjs')
const { stopLabJob } = await load('lab-lock.mjs')
const { labJobName } = await load('setup-jobs.mjs')

const READ_ONLY_USR = '60 1 0:35 / /usr ro shared:1 - btrfs /dev/vda3 rw\n'

/** The root script Kovo offers for a missing newuidmap on a host with `manager`. */
async function rootScript(manager, osRelease, more = {}) {
  const files = new Map(
    Object.entries({
      ...{ '/run/systemd/system': '', '/dev/net/tun': '', '/etc/os-release': osRelease },
      ...{ '/etc/subuid': 'ana:100000:65536\n', '/etc/subgid': 'ana:100000:65536\n' },
      ...more,
    }),
  )
  const read = async path => {
    if (files.has(path)) return files.get(path)
    throw Object.assign(new Error(`ENOENT ${path}`), { code: 'ENOENT' })
  }
  const ctx = {
    ...{ homedir: '/fake-home', env: {}, log: () => {} },
    fs: {
      ...{ readFile: read, open: read, mkdir: async () => {} },
      access: async path => void (await read(path)),
      writeFile: async (path, text) => void files.set(path, text),
      rm: async path => void files.delete(path),
    },
    exec: async (cmd, args) => {
      if (cmd === 'id')
        return { code: 0, stdout: args[0] === '-u' ? '1000\n' : 'ana\n', stderr: '' }
      const code = [manager, 'nft', 'sudo'].includes(args.at(-1)) ? 0 : 1
      return { code, stdout: '', stderr: '' }
    },
  }
  const fixes = await hostFixes(ctx, { user: 'ana', uid: '1000' })
  assert.equal(fixes.steps.length, 1, JSON.stringify(fixes))
  await needsHuman(ctx, fixes.reasons, fixes.steps)
  return files.get(linuxPaths(ctx.homedir, {}).enableScript)
}

/** What `script` ran and said while another package manager is at work for the first `busy` looks. */
function runBusy(t, script, busy) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-busy-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const log = join(dir, 'log')
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  writeFileSync(log, '')
  const tool = (name, body) =>
    writeFileSync(join(bin, name), `#!/bin/sh\n${body}\n`, { mode: 0o755 })
  const recorded = `printf '%s\\n' "$(basename "$0") $*\${ZYPP_LOCK_TIMEOUT:+ timeout=$ZYPP_LOCK_TIMEOUT}" >> '${log}'`
  for (const name of ['apt-get', 'dnf', 'pacman', 'zypper', 'rpm-ostree', 'sleep'])
    tool(name, `[ "$1" = status ] || [ "$1" = -Q ] || ${recorded}`)
  tool('stat', 'echo 4242')
  tool('ls', ':')
  for (const name of ['dpkg', 'rpm']) tool(name, 'exit 1')
  for (const name of ['newuidmap', 'newgidmap']) tool(name, ':') // what the install brings
  // Every wait ends in a `grep` for the one that is at work; each look counts one of them down.
  const left = join(dir, 'left')
  writeFileSync(left, 'x'.repeat(busy))
  const look = `read -r n < '${left}'; [ -n "$n" ] && printf %s "\${n#x}" > '${left}'`
  tool('grep', `case "$*" in *Status:*) exit 1;; esac\n${look}`)
  const res = spawnSync('/bin/sh', ['-c', script.replaceAll('/fake-home', dir)], {
    env: { PATH: `${bin}:/usr/bin:/bin` },
    encoding: 'utf8',
  })
  return { ...res, ran: readFileSync(log, 'utf8').trim().split('\n') }
}

const APT_INSTALL = 'apt-get install -y -o DPkg::Lock::Timeout=-1 uidmap'
const PACMAN_INSTALL = 'pacman -S --noconfirm shadow'
const OSTREE_INSTALL =
  'rpm-ostree install --idempotent --allow-inactive --assumeyes --apply-live shadow-utils'
const OSTREE = { '/proc/self/mountinfo': READ_ONLY_USR, '/run/ostree-booted': '' }

describe('the root script while this computer installs its own updates', () => {
  for (const { manager, osRelease, more, waits, runs } of [
    {
      ...{ manager: 'apt-get', osRelease: 'ID=ubuntu\n', waits: true },
      runs: ['apt-get update', APT_INSTALL],
    },
    { manager: 'pacman', osRelease: 'ID=arch\n', waits: true, runs: [PACMAN_INSTALL] },
    {
      ...{ manager: 'rpm-ostree', osRelease: 'ID=fedora\n', more: OSTREE, waits: true },
      runs: [OSTREE_INSTALL],
    },
    {
      ...{ manager: 'zypper', osRelease: 'ID=opensuse-leap\nID_LIKE="suse"\n', waits: false },
      runs: ['zypper --non-interactive install shadow timeout=-1'],
    },
    {
      ...{ manager: 'dnf', osRelease: 'ID=fedora\n', waits: false },
      runs: ['dnf install -y shadow-utils'],
    },
  ]) {
    test(`${manager}: says that it waits, then waits as long as it takes`, async t => {
      const script = await rootScript(manager, osRelease, more)
      const { status, stdout, stderr, ran } = runBusy(t, script, 3)
      assert.equal(status, 0, stderr)
      assert.match(stdout, /^Kovo: waiting for this computer to finish its own updates/)
      assert.deepEqual(ran, [...(waits ? Array(3).fill('sleep 2') : []), ...runs])
    })
  }

  test('a failed apt-get points at its own output before the package sources', async () => {
    const script = await rootScript('apt-get', 'ID=ubuntu\n')
    assert.match(script, /The apt-get output above says why\. If it names a package source, check/)
  })
})

/** A repo with the record of its lab job: `running`, or ended with `result`. */
function labWith(t, end) {
  const h = harness(t)
  for (const dir of ['.git', '.kovo']) mkdirSync(join(h.repo, dir))
  jobs.publishJob(h.home, labJobName(h.repo), {
    ...{ schema: jobs.JOB_SCHEMA, pid: process.pid, startedAt: Date.now() },
    task: { kind: 'lab_boot', repo: h.repo },
    ...end,
  })
  return h
}
const RUNNING = { kind: 'running', progress: { label: 'building web', step: 3, total: 8 } }
const FAILED = {
  kind: 'finished',
  result: { kind: 'error', reason: 'The image build ran out of disk space.', fixes: [] },
}

function labDown(h, removal = project => ({ kind: 'down', project, removed: ['1 container(s)'] })) {
  let dead = false
  const port = {
    ...{ now: Date.now, sleep: async () => {} },
    ...{ kill: () => (dead = true), isAlive: () => !dead },
  }
  return h.cli(['lab', 'down', '--json'], {
    setup: {
      stopLabJob: (home, repo) => stopLabJob(home, repo, port),
      labDown: async (_engine, _home, project) => removal(project),
    },
  })
}
const labBoot = h => h.cli(['lab', 'boot', '--json'])

describe('kovo lab boot after kovo lab down', () => {
  test('a boot that lab down stopped was reported by lab down, so the next boot boots at once', async t => {
    const h = labWith(t, RUNNING)
    const down = await labDown(h)
    assert.match(down.data.message, /^Stopped the lab boot that was under way/)
    const booted = await labBoot(h)
    assert.match(booted.data.message, /The lab is healthy/)
    assert.equal(h.calls.filter(call => call === 'lab_boot').length, 1)
  })

  test('a lab down that failed did not say that it stopped the boot: the next boot does, once', async t => {
    const h = labWith(t, RUNNING)
    const down = await labDown(h, project => ({ kind: 'failed', project, reason: 'no engine' }))
    assert.equal(down.envelope.status, 'error')
    assert.deepEqual((await labBoot(h)).data.job, { kind: 'cancelled' })
    assert.match((await labBoot(h)).data.message, /The lab is healthy/)
  })

  test('a failure nobody has seen is still reported once, also after a lab down', async t => {
    for (const downFirst of [false, true]) {
      const h = labWith(t, FAILED)
      if (downFirst) assert.equal((await labDown(h)).envelope.status, 'ok')
      const failed = await labBoot(h)
      assert.equal(failed.envelope.status, 'lab_boot_failed')
      assert.match(failed.data.message, /ran out of disk space/)
      assert.match((await labBoot(h)).data.message, /The lab is healthy/)
    }
  })
})
