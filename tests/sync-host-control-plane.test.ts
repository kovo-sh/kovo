/**
 * Real-process E2E for `scripts/sync-host-control-plane.mts` on the tracked manifest, with a PATH `systemctl` shim:
 * a landing subscriber may run a system executable, and a unit without a timer is a standing service.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { type TestContext, test } from 'node:test'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const SCRIPT = join(REPO_ROOT, 'scripts/sync-host-control-plane.mts')
const MANIFEST_REL = 'scripts/host-control-plane.json'
const DRAINER = 'kovo-coord-backlog-drainer'
const WAKE = 'wake-coord-backlog-drainer'

interface Unit {
  name: string
  script: string
  service: string[]
  timer: string[] | null
}
interface Manifest {
  landingSubscribers: { id: string; script: string }[]
  guardianUnits: Unit[]
}

const SHIM = `#!/bin/sh
echo "$*" >> "$SHIM_LOG"
[ "$*" != "$SHIM_FAIL" ]
`

/** A landing in its own process: the real bus dispatches the wake rule of the synced hooks file. */
const LANDING = `
import { DRAINER_WAKE_STAMP } from './scripts/lib/drainer-wake.mts'
import { dispatchMainLandingSubscribers, loadMainLandingSubscribers } from './scripts/lib/main-landing-bus.mts'
const [hooksPath, statePath, id] = process.argv.slice(1)
const { invalid, subscribers: all } = loadMainLandingSubscribers(hooksPath)
const subscribers = all.filter(s => s.id === id)
const event = {
  schemaVersion: 1, sha: 'a'.repeat(40), branch: 'agents/x', stream: 'x', priority: 'normal',
  changedFiles: [], touchesKernel: false, mergedAt: new Date().toISOString(),
}
const { outcomes } = dispatchMainLandingSubscribers(event, { subscribers, statePath })
console.log(JSON.stringify({ stampName: DRAINER_WAKE_STAMP, invalid, subscribers, outcomes }))
`

function makeHost(t: TestContext, edit: (m: Manifest) => void = () => {}) {
  const home = mkdtempSync(join(tmpdir(), 'sync-hcp-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const repo = join(home, 'repo')
  const state = join(home, 'state')
  const systemd = join(home, 'systemd')
  const bin = join(home, 'bin')
  const log = join(home, 'systemctl.log')
  const manifest = JSON.parse(readFileSync(join(REPO_ROOT, MANIFEST_REL), 'utf8')) as Manifest
  edit(manifest)
  for (const { script } of [...manifest.landingSubscribers, ...manifest.guardianUnits]) {
    if (script.startsWith('/')) continue
    mkdirSync(dirname(join(repo, script)), { recursive: true })
    writeFileSync(join(repo, script), '')
  }
  writeFileSync(join(repo, MANIFEST_REL), JSON.stringify(manifest))
  mkdirSync(bin)
  mkdirSync(systemd)
  writeFileSync(join(bin, 'systemctl'), SHIM)
  chmodSync(join(bin, 'systemctl'), 0o755)
  const run = (args: readonly string[] = [], fail = 'none') => {
    writeFileSync(log, '')
    const dirs = ['--repo-dir', repo, '--state-dir', state, '--systemd-dir', systemd]
    const r = spawnSync(process.execPath, [SCRIPT, '--json', ...dirs, ...args], {
      encoding: 'utf8',
      env: {
        ...process.env,
        HOME: home,
        PATH: `${bin}:${process.env.PATH ?? ''}`,
        SHIM_LOG: log,
        SHIM_FAIL: fail,
      },
    })
    return {
      code: r.status,
      stderr: r.stderr,
      report: r.stdout === '' ? null : JSON.parse(r.stdout),
      calls: readFileSync(log, 'utf8').split('\n').filter(Boolean),
    }
  }
  return { state, systemd, run }
}

const wakeDecision = (report: { plan: { subscribers: { id: string; kind: string }[] } }) =>
  report.plan.subscribers.find(s => s.id === WAKE)?.kind

test('the wake subscriber runs /usr/bin/touch: a landing writes the stamp the drainer watches', async t => {
  const h = makeHost(t)
  const r = h.run()
  assert.equal(r.code, 0, r.stderr)
  assert.equal(wakeDecision(r.report), 'enabled')
  const hooks = join(h.state, 'main-landing-hooks.json')
  const landing = spawnSync(
    process.execPath,
    ['--input-type=module', '-e', LANDING, hooks, join(h.state, 'hooks-state.json'), WAKE],
    { cwd: REPO_ROOT, encoding: 'utf8' },
  )
  assert.equal(landing.status, 0, landing.stderr)
  const sent = JSON.parse(landing.stdout) as {
    stampName: string
    invalid: unknown[]
    subscribers: { enabled: boolean; command: string[] }[]
    outcomes: { kind: string }[]
  }
  const stamp = join(h.state, sent.stampName)
  assert.deepEqual(sent.invalid, [])
  assert.deepEqual(
    sent.subscribers.map(s => [s.enabled, s.command]),
    [[true, ['/usr/bin/touch', stamp]]],
  )
  assert.equal(sent.outcomes[0]?.kind, 'spawned')
  while (!existsSync(stamp) && !t.signal.aborted) await delay(10, undefined, { signal: t.signal })
})

test('an absent system executable is disabled; a path outside the system bin dirs is refused', t => {
  const withScript = (script: string) =>
    makeHost(t, m => {
      for (const s of m.landingSubscribers) if (s.id === WAKE) s.script = script
    }).run(['--check'])
  const absent = withScript('/usr/bin/kovo-no-such-executable')
  assert.equal(wakeDecision(absent.report), 'disabled_script_missing')
  for (const script of ['/tmp/touch', '/usr/bin/../../tmp/touch', '/usr/bin/..']) {
    const r = withScript(script)
    assert.equal(r.code, 2, script)
    assert.match(r.stderr, /script must be/)
  }
})

test('the drainer is a standing service with no timer; every other unit keeps service + timer', t => {
  const h = makeHost(t)
  const r = h.run()
  assert.equal(r.code, 0, r.stderr)
  const files = readdirSync(h.systemd)
  assert.ok(files.includes(`${DRAINER}.service`))
  assert.ok(!files.includes(`${DRAINER}.timer`))
  const service = readFileSync(join(h.systemd, `${DRAINER}.service`), 'utf8')
  assert.match(service, /^Type=simple$/m)
  assert.ok(r.calls.includes(`--user enable --now ${DRAINER}.service`))
  assert.ok(!r.calls.some(c => c.includes(`${DRAINER}.timer`)))
  const others = (r.report.plan.units as { name: string }[]).filter(u => u.name !== DRAINER)
  assert.ok(others.length > 0)
  for (const { name } of others) {
    assert.ok(files.includes(`${name}.service`) && files.includes(`${name}.timer`), name)
    assert.ok(r.calls.includes(`--user enable --now ${name}.timer`), name)
  }
  const again = h.run()
  assert.equal(again.report.status, 'in_sync')
  assert.deepEqual(again.calls, [])
})

test('an installed drainer timer is disabled, then removed; a failed disable is retried', t => {
  const h = makeHost(t)
  assert.equal(h.run().code, 0)
  const timer = join(h.systemd, `${DRAINER}.timer`)
  writeFileSync(timer, '[Timer]\nOnUnitInactiveSec=5min\n')
  const disable = `--user disable --now ${DRAINER}.timer`

  const failed = h.run([], disable)
  assert.equal(failed.code, 1)
  assert.equal(failed.report.status, 'activation_pending')
  assert.deepEqual(failed.report.applied.stillPending, [DRAINER])
  assert.ok(existsSync(timer))

  const retried = h.run()
  assert.equal(retried.code, 0, retried.stderr)
  assert.deepEqual(retried.report.applied.timersRemoved, [`${DRAINER}.timer`])
  assert.ok(!existsSync(timer))
  assert.deepEqual(retried.calls.slice(0, 3), [
    disable,
    '--user daemon-reload',
    `--user enable --now ${DRAINER}.service`,
  ])
  assert.equal(h.run(['--check']).code, 0)
})

test('a unit without a timer must be a service that systemd starts and keeps running', t => {
  for (const line of ['Type=simple', 'Restart=always', 'WantedBy=default.target']) {
    const r = makeHost(t, m => {
      for (const u of m.guardianUnits)
        if (u.name === DRAINER) u.service = u.service.filter(l => l !== line)
    }).run(['--check'])
    assert.equal(r.code, 2, line)
    assert.ok(r.stderr.includes(`must set ${line}`), r.stderr)
  }
})
