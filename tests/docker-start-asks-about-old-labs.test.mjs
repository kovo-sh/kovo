// @linux-only: the cases of a Linux computer run Kovo's real Linux host code, which reads /proc
/**
 * Docker starts labs together with itself. Every command that starts Kovo's own Docker goes through one place (`runtimeFor`), which asks
 * first while the path of a lab without a start record leads through a link, and looks afterwards at what Docker started. What Kovo
 * stopped then is in the answer of that command. Only the user's yes for that lab, and `kovo lab stop` and `kovo lab down` of such a lab,
 * go on without the question. Setup's app counts as such a lab too when nothing of it is on record, until Docker had nothing of it.
 * A machine that is on with its Docker off is no other case: a command that starts that Docker asks and looks in the same way.
 * The real commands and runtimes run on the stand-in computers of `helpers/lab-computer.mjs`.
 */
import assert from 'node:assert/strict'
import { mkdirSync, readdirSync, renameSync, rmSync, symlinkSync } from 'node:fs'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { LAB_COMPOSE_FILE } from '../packages/cli/src/lab-boot.mjs'
import { recordStart } from '../packages/cli/src/lab-folders.mjs'
import { recordPath } from '../packages/cli/src/lab-record.mjs'
import { recordScan } from '../packages/cli/src/scan-record.mjs'
import { loadSetupState, saveSetupState } from '../packages/cli/src/setup-state.mjs'
import { cmdUpgrade } from '../packages/cli/src/stack-upgrade.mjs'
import { createContext } from '../packages/cli/src/util.mjs'
import { encodePayload } from '../packages/cli/src/wire.mjs'
import { SYSTEMS } from './helpers/kovo-machines.mjs'
import { labComputer } from './helpers/lab-computer.mjs'
import { leftByOlderKovo } from './helpers/older-kovo.mjs'

const RAN =
  /Docker started the lab of \S+desk together with itself, although `kovo down` had stopped it\..*may have run on this lab's data\. Kovo stopped it and kept the data\./
const RAN_UNKNOWN =
  /Docker started the lab of \S+desk together with itself, and Kovo has no record of the folder .*may have run on this lab's data\. Kovo stopped it and kept the data\./
const COMMANDS = {
  login: () => ['login'],
  logs: () => ['logs'],
  'lab logs': pc => ['lab', 'logs', '--repo', pc.shop],
}
const JSON_COMMANDS = ['login', 'lab logs']
/** How Kovo's Docker came to be off, and whether its machine is on. */
const OFF = {
  'the machine is off': { how: 'offByRestart', on: false },
  'the machine is on': { how: 'engineOff', on: true },
}

for (const [system, { make, skip }] of Object.entries(SYSTEMS))
  for (const [name, argsOf] of Object.entries(COMMANDS)) {
    const calls = JSON_COMMANDS.includes(name) ? [[], ['--json']] : [[]]
    const cases = calls.flatMap(json => Object.entries(OFF).map(([when, off]) => [json, when, off]))
    for (const [json, when, { how, on }] of cases)
      test(
        `${system}: kovo ${[name, ...json].join(' ')} asks before it starts Kovo's Docker, and says what that Docker started: ${when}`,
        { skip },
        async t => {
          const pc = await labComputer(t, make)
          await pc[how]()
          pc.link()
          const asked = await pc.cli(...argsOf(pc), ...json)
          assert.equal(asked.code, 0, asked.said)
          assert.match(asked.said, /Kovo did not start its Docker/)
          assert.ok(asked.said.includes(`${pc.desk} is a link to ${pc.other}`), asked.said)
          // Colima is told to start a machine that is on, and leaves it as it is.
          const did = pc.world.did.filter(what => !on || what !== 'the machine started')
          assert.deepEqual([pc.world.on, did], [on, []])
          if (asked.envelope !== null) assert.equal(asked.envelope.status, 'needs_human')

          pc.putBack()
          const looked = await pc.cli(...argsOf(pc), ...json)
          assert.ok(pc.world.did.includes('its Docker started'), looked.said)
          assert.equal(pc.labs.runs(pc.deskProject), false)
          assert.match(looked.said, on ? RAN_UNKNOWN : RAN)
          if (looked.envelope !== null)
            assert.ok(
              looked.envelope.warnings.some(
                ({ code, message }) =>
                  code === 'lab_stopped' && (on ? RAN_UNKNOWN : RAN).test(message),
              ),
            )
          // Said once.
          assert.doesNotMatch(
            (await pc.cli(...argsOf(pc), ...json)).said,
            /Docker started the lab of/,
          )
        },
      )
  }

for (const [system, { make, skip }] of Object.entries(SYSTEMS))
  for (const word of ['stop', 'down'])
    test(
      `${system}: kovo lab ${word} asks when it is about another lab; of that lab it goes on, and says what ran`,
      { skip },
      async t => {
        for (const json of [[], ['--json']]) {
          const pc = await labComputer(t, make)
          await pc.off()
          pc.link()
          const flag = word === 'stop' ? '--app-folder' : '--repo'
          const asked = await pc.cli('lab', word, flag, pc.shop, ...json)
          assert.match(asked.said, /Kovo did not start its Docker/)
          assert.ok(asked.said.includes(`${pc.desk} is a link to ${pc.other}`), asked.said)
          assert.deepEqual([pc.world.on, pc.world.did], [false, []])
          const done = await pc.cli('lab', word, flag, pc.desk, ...json)
          assert.equal(done.code, 0, done.said)
          assert.doesNotMatch(done.said, /did not start its Docker/)
          assert.match(
            done.said,
            /Docker started the lab of \S+desk together with itself, .*may have run on this lab's data\. Kovo stopped it and kept the data\./,
          )
          assert.ok(done.said.includes(`Its path leads to ${pc.other} now`), done.said)
          if (done.envelope !== null)
            assert.ok(
              done.envelope.warnings.some(({ code }) => code === 'lab_stopped'),
              done.said,
            )
          assert.equal(pc.labs.runs(pc.deskProject), false)
        }
      },
    )

for (const system of ['Linux', 'macOS'])
  for (const isLinked of [true, false])
    test(
      `${system}: a machine that is on and does not work ${isLinked ? 'is not restarted while a link is on the path of such a lab' : 'is restarted, and Kovo says what its Docker started'}`,
      { skip: SYSTEMS[system].skip },
      async t => {
        const pc = await labComputer(t, SYSTEMS[system].make)
        pc.labs.shutdown()
        pc.labs.asOlderKovoLeftIt(pc.deskProject)
        if (isLinked) pc.link()
        pc.world.broken = true
        // It works again once it has stopped. `colima start` leaves a machine alone that is on, and is said all the same.
        const { did } = pc.world
        const push = did.push.bind(did)
        did.push = (...what) => {
          if (what.includes('the machine stopped')) pc.world.broken = false
          return push(...what)
        }
        const answer = await pc.cli('up', '--no-wait')
        if (isLinked) {
          assert.equal(answer.code, 0, answer.said)
          assert.ok(answer.said.includes(`${pc.desk} is a link to ${pc.other}`), answer.said)
          assert.equal(pc.world.on, true)
          for (const event of ['the machine stopped', 'Kovo started'])
            assert.ok(!did.includes(event))
          return
        }
        assert.equal(answer.code, 0, answer.said)
        assert.ok(did.lastIndexOf('the machine started') > did.indexOf('the machine stopped'))
        assert.ok(did.includes('the machine stopped'))
        assert.equal(pc.labs.runs(pc.deskProject), false)
        assert.match(answer.said, /Docker started the lab of \S+desk together with itself/)
      },
    )

for (const isLinked of [true, false])
  test(`a first start that did not end, with ${isLinked ? 'a link to another app' : 'another folder'} at its path: kovo up names it, and nothing starts it by itself`, async t => {
    const pc = await labComputer(t, SYSTEMS.macOS.make)
    recordStart(pc.home, pc.deskProject, pc.desk, LAB_COMPOSE_FILE)
    rmSync(recordPath(pc.home, pc.deskProject))
    pc.labs.shutdown()
    pc.link()
    if (!isLinked) {
      rmSync(pc.desk)
      renameSync(pc.other, pc.desk)
    }
    const up = await pc.cli('up', '--no-wait', '--json')
    assert.equal(up.code, 0, up.said)
    const said = up.envelope.warnings.filter(({ code }) => code === 'lab_stays_off')
    assert.equal(said.length, 1, up.said)
    const why = isLinked
      ? `that path leads to ${pc.other} now, and led to ${pc.desk} when the lab was last started`
      : `The folder at ${pc.desk} is not the one the lab was started with`
    assert.ok(said[0].message.includes(why), up.said)
    if (!isLinked)
      assert.ok(said[0].message.includes(`kovo lab boot --repo ${pc.desk} --json`), up.said)
    pc.labs.restart()
    assert.equal(pc.labs.runs(pc.deskProject), false)
  })

test('a lab whose folder is gone, below a link that was always there, keeps nothing off', async t => {
  for (const isThere of [true, false]) {
    const pc = await labComputer(t, SYSTEMS.macOS.make)
    const [disk, code] = [join(dirname(pc.desk), 'disk'), join(dirname(pc.desk), 'code')]
    mkdirSync(disk)
    symlinkSync(disk, code)
    const project = pc.lab(join(code, 'desk'))
    recordStart(pc.home, pc.deskProject, pc.desk, LAB_COMPOSE_FILE)
    await pc.off()
    if (!isThere) rmSync(join(disk, 'desk'), { recursive: true })
    const up = await pc.cli('up', '--no-wait')
    assert.equal(up.code, 0, up.said)
    assert.equal(pc.world.on, !isThere)
    assert.equal(up.said.includes(`${code} is a link to ${disk}`), isThere, up.said)
    assert.equal(pc.labs.runs(project), false)
  }
})

const refuses = async () => {
  throw Object.assign(new Error('refused'), { code: 'ECONNREFUSED' })
}
/** Kovo's server, which answers and has these runs that have not ended. */
const serverWith = openRuns => async url => {
  if (url.endsWith('/health')) return { status: 200, headers: {}, text: '{"status":"ok"}' }
  const result = { projects: [], recentRuns: [], openRuns }
  const text = JSON.stringify(encodePayload({ result }).t)
  return { status: 200, headers: { 'content-type': 'application/json' }, text }
}

/**
 * `kovo upgrade` of a release on this computer. `running`: the version of the server that its image is; `request`: what Kovo's server
 * answers.
 */
async function upgrade(pc, flags, running, request = refuses) {
  let [stdout, stderr] = ['', '']
  const release = /"org\.opencontainers\.image\.version":"[^"]*"/
  const ctx = {
    ...createContext({
      env: {
        ...{ PATH: join(pc.homedir, 'no-programs'), KOVO_DISABLE_UPDATE_CHECK: '1' },
        KOVO_TOKEN: 'b'.repeat(64),
      },
      ...{ homedir: pc.homedir, cwd: pc.homedir, platform: pc.platform, sleep: async () => {} },
      readTextFile: () => {
        throw Object.assign(new Error('no such file'), { code: 'ENOENT' })
      },
      request,
      runner: async (cmd, args, options) => {
        const answer = await pc.world.runner(cmd, args, options)
        if (running === undefined || !release.test(answer.stdout)) return answer
        const label = `"org.opencontainers.image.version":"${running}"`
        return { ...answer, stdout: answer.stdout.replace(release, label) }
      },
      ...{ stdout: text => (stdout += text), stderr: text => (stderr += text) },
    }),
    // The CLI of a release.
    installSource: () => ({ kind: 'package' }),
  }
  const code = await cmdUpgrade(ctx, { wait: false, ...flags })
  return { code, said: stdout + stderr, envelope: flags.json ? JSON.parse(stdout) : null }
}

/** `desk` runs although `kovo down` had stopped it, and Docker was on before the command. */
async function startedByDocker(t) {
  const pc = await labComputer(t, SYSTEMS.macOS.make)
  await pc.off()
  await pc.world.runner(...pc.startMachine)
  pc.world.did.length = 0
  assert.equal(pc.labs.runs(pc.deskProject), true)
  return pc
}

for (const [name, run] of Object.entries({
  'kovo up': pc => pc.cli('up', '--no-wait', '--json'),
  'kovo upgrade': pc => upgrade(pc, { json: true }),
}))
  test(`${name} looks at what Docker started before Kovo starts`, async t => {
    const pc = await startedByDocker(t)
    const answer = await run(pc)
    assert.equal(answer.code, 0, answer.said)
    assert.deepEqual(pc.world.did, ['the lab of desk stopped', 'Kovo started'])
    const said = answer.envelope.warnings.filter(({ code }) => code === 'lab_stopped')
    assert.deepEqual([said.length, RAN.test(said[0]?.message)], [1, true], answer.said)
  })

test('kovo upgrade --json says what Kovo stopped also when the image is another server', async t => {
  const pc = await startedByDocker(t)
  const answer = await upgrade(pc, { json: true }, 'v0.0.1')
  assert.notEqual(answer.code, 0)
  assert.match(answer.envelope.data.message, /v0\.0\.1/)
  assert.ok(
    answer.envelope.warnings.some(
      ({ code, message }) => code === 'lab_stopped' && RAN.test(message),
    ),
    answer.said,
  )
  assert.deepEqual(pc.world.did, ['the lab of desk stopped'])
})

test('kovo upgrade asks whether a scan runs before it stops a lab: refused, it has touched none, and forced, it looks first', async t => {
  const pc = await startedByDocker(t)
  const scans = serverWith([{ id: 'run-1', status: 'running' }])
  const refused = await upgrade(pc, { json: true }, undefined, scans)
  assert.notEqual(refused.code, 0)
  assert.match(refused.envelope.data.message, /Active scan\(s\) in progress/)
  assert.deepEqual([pc.world.did, pc.labs.runs(pc.deskProject)], [[], true], refused.said)

  const forced = await upgrade(pc, { json: true, force: true }, undefined, scans)
  assert.equal(forced.code, 0, forced.said)
  assert.deepEqual(pc.world.did, ['the lab of desk stopped', 'Kovo started'])
})

test('kovo upgrade goes on with a scan that is only paused, and says how to go on with it afterwards', async t => {
  const pc = await startedByDocker(t)
  const paused = { id: 'run-1', status: 'paused', sendsRequests: false }
  const answer = await upgrade(pc, { json: true }, undefined, serverWith([paused]))
  assert.equal(answer.code, 0, answer.said)
  assert.deepEqual(pc.world.did, ['the lab of desk stopped', 'Kovo started'])
  const { data, warnings } = answer.envelope
  assert.deepEqual([data.forced, data.activeScans], [false, { checked: true, count: 0 }])
  const [kept] = warnings.filter(({ code }) => code === 'scans_kept')
  assert.match(kept.message, /keeps .* run-1 \(paused\) with `kovo runs resume run-1 --json`\.$/)
})

const RUN = '11111111-2222-4333-8444-555555555555'

for (const [what, first] of Object.entries({
  starts: [],
  'was paused and goes on': [{ id: RUN, status: 'paused', sendsRequests: false }],
}))
  test(`kovo upgrade does not cut off a scan that ${what} while the new images are pulled, and --force says so`, async t => {
    const pc = await startedByDocker(t)
    let open = first
    const { runner } = pc.world
    pc.world.runner = (cmd, args, options) => {
      if (args.includes('pull')) open = [{ id: RUN, status: 'running', sendsRequests: true }]
      return runner(cmd, args, options)
    }
    const request = url => serverWith(open)(url)
    const refused = await upgrade(pc, { json: true, pull: true }, undefined, request)
    assert.match(refused.envelope.data.message, /Active scan\(s\) in progress/)
    assert.deepEqual(
      refused.envelope.warnings.filter(({ code }) => code === 'scans_kept'),
      [],
    )
    assert.equal(pc.world.did.includes('Kovo started'), false, refused.said)

    open = first
    const forced = await upgrade(pc, { pull: true, force: true }, undefined, request)
    assert.equal(forced.code, 0, forced.said)
    assert.match(
      forced.said,
      /--force: upgrading with 1 active scan\(s\); they will be interrupted/,
    )
  })

test('kovo upgrade does not cut off a `kovo scan` that is about to approve the scope of its run', async t => {
  const pc = await startedByDocker(t)
  const waiting = serverWith([{ id: RUN, status: 'waiting', sendsRequests: false }])
  recordScan(pc.home, RUN, 'http://127.0.0.1:8000', { failOn: 'high' })
  const refused = await upgrade(pc, { json: true }, undefined, waiting)
  const told = JSON.stringify(refused.envelope.remediation)
  assert.ok(told.includes(`kovo wait ${RUN}`), refused.said)
  assert.deepEqual(pc.world.did, [])
  rmSync(join(pc.home, 'scans'), { recursive: true })
  assert.equal((await upgrade(pc, { json: true }, undefined, waiting)).code, 0)
})

/** `desk` is setup's app, and nothing at all of its lab is on record. Kovo is off. */
async function setupsAppWithoutRecord(t) {
  const pc = await labComputer(t, SYSTEMS.macOS.make)
  saveSetupState(pc.home, {
    ...loadSetupState(pc.home, 0),
    app: { kind: 'repo', path: pc.desk },
  })
  await pc.off()
  for (const name of readdirSync(join(pc.home, 'labs')))
    if (name.startsWith(pc.deskProject)) rmSync(join(pc.home, 'labs', name))
  leftByOlderKovo(pc.home)
  return pc
}

test("setup's app of which nothing is on record: behind a link Kovo asks, in a plain folder it stops what Docker started", async t => {
  const pc = await setupsAppWithoutRecord(t)
  pc.link()
  const asked = await pc.cli('up', '--no-wait', '--json')
  assert.equal(asked.envelope.status, 'needs_human', asked.said)
  assert.ok(asked.envelope.data.message.includes(`${pc.desk} is a link to ${pc.other}`), asked.said)
  assert.deepEqual([pc.world.on, pc.world.did], [false, []])

  pc.putBack()
  const up = await pc.cli('up', '--no-wait', '--json')
  assert.equal(up.envelope.status, 'ok', up.said)
  const said = up.envelope.warnings.filter(({ code }) => code === 'lab_stopped')
  assert.equal(said.length, 1, up.said)
  assert.match(
    said[0].message,
    /^Docker started the lab of \S+desk together with itself, and Kovo has no record of the folder .*may have run on this lab's data\. Kovo stopped it/,
  )
  const { did } = pc.world
  assert.ok(did.indexOf('the lab of desk stopped') > did.indexOf('its Docker started'))
  assert.ok(did.indexOf('the lab of desk stopped') < did.indexOf('Kovo started'), did.join())
  pc.labs.restart()
  assert.equal(pc.labs.runs(pc.deskProject), false)
})

test("setup's app of which Docker had nothing keeps nothing off, also behind a link", async t => {
  const pc = await setupsAppWithoutRecord(t)
  pc.labs.remove(pc.deskProject)
  assert.equal((await pc.cli('up', '--no-wait', '--json')).envelope.status, 'ok')
  assert.equal((await pc.cli('down', '--json')).envelope.status, 'ok')
  assert.equal(pc.world.on, false)
  pc.link()
  const up = await pc.cli('up', '--no-wait', '--json')
  assert.deepEqual([up.envelope.status, pc.world.on], ['ok', true], up.said)
})
