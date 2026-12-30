/**
 * A mounted file that an editor saves (a new file, renamed into its place) at the moment its container starts: Docker loses it and
 * refuses the container, with the error of Docker 29.9 (`packages/cli/src/lab-saved-files.mjs`, `bringLabUp`). Kovo starts what is left
 * again for as long as the file was really replaced and the lab has time. A file that is missing, that nobody replaced, or that leads
 * out of the app by then, gets no other start. A stubbed Compose and real files; no Docker, no network.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, renameSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { labCompose } from '../packages/cli/src/lab-repo-config.mjs'
import { bringLabUp, diagnoseFailedUp } from '../packages/cli/src/lab-up-failure.mjs'

const PROJECT = 'kovo-lab-app-a'
const OVERRIDE = '{"services":{}}'
const PLACE = '/var/lib/docker/tmp/safe-mount1514085107'
const LOST =
  'failed to create task for container: failed to create shim task: OCI runtime create failed: runc create failed: unable to start ' +
  `container process: error during container init: error mounting "${PLACE}" to rootfs at "/seed.json": mount src=${PLACE}, ` +
  'dst=/seed.json, dstFd=/proc/thread-self/fd/11, flags=MS_BIND|MS_REC: no such file or directory'
const FOLDER = `/var/lib/docker/volumes/${PROJECT}_kovo-app-folder/_data`
const MISSING = `cannot access path ${FOLDER}/seed.json: lstat ${FOLDER}/seed.json: no such file or directory`
const OUTSIDE = `path concatenation escapes the base directory, base: ${FOLDER}, subpath: seed.json`
const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })

/**
 * `web` mounts `seed.json`; with `oneTime` it waits for the one-time `migrate`. `refusals`: what Docker says at each start of `web`, in turn, and
 * what happens to the files just before it says so; the last one again and again with `always`. Each start takes 20 seconds.
 */
function lab(t, refusals, { oneTime = false, always = false } = {}) {
  const top = mkdtempSync(join(tmpdir(), 'kovo-saved-file-'))
  t.after(() => rmSync(top, { recursive: true, force: true }))
  const repo = join(top, 'app')
  const seed = join(repo, 'seed.json')
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  writeFileSync(join(top, 'outside.json'), '{}')
  writeFileSync(seed, '{}')
  const files = {
    save: () => {
      writeFileSync(`${seed}.new`, '{"a":1}')
      renameSync(`${seed}.new`, seed)
    },
    remove: () => rmSync(seed),
    remake: () => {
      rmSync(seed)
      writeFileSync(`${seed}.other`, '')
      writeFileSync(seed, '{"a":1}')
    },
    leave: () => {},
    leadOut: () => {
      rmSync(seed)
      symlinkSync(join(top, 'outside.json'), seed)
    },
  }
  const bind = { type: 'bind', source: seed, target: '/seed.json', read_only: true }
  const waits = { migrate: { condition: 'service_completed_successfully', required: true } }
  const services = oneTime
    ? { migrate: {}, web: { volumes: [bind], depends_on: waits } }
    : { web: { volumes: [bind] } }
  const model = { name: PROJECT, services }
  const containers = new Map()
  const ups = []
  let now = 0
  const compose = async args => {
    if (args.includes('ps')) {
      const rows = [...containers].map(([Service, State]) => ({ Service, State, ExitCode: 0 }))
      return ok(rows.map(row => JSON.stringify(row)).join('\n'))
    }
    if (!args.includes('up')) return ok()
    const at = args.indexOf('--no-deps')
    const names = at === -1 ? Object.keys(services) : args.slice(at + 1)
    ups.push(names)
    now += 20_000
    for (const name of names) containers.set(name, name === 'migrate' ? 'exited' : 'created')
    const refusal = refusals[ups.length - 1] ?? (always ? refusals.at(-1) : undefined)
    if (refusal === undefined) {
      containers.set('web', 'running')
      return ok()
    }
    files[refusal.after]()
    const events = ` Container ${PROJECT}-web-1 Created \n Container ${PROJECT}-web-1 Starting `
    return { code: 1, stdout: '', stderr: `${events}\nError response from daemon: ${refusal.says}` }
  }
  const engine = { kovoProject: 'kovo', compose, docker: async () => ok() }
  const run = labCompose(engine, { repo, project: PROJECT, args: ['-p', PROJECT], env: {} })
  const boot = { project: PROJECT, before: { kind: 'known', rows: [] }, since: null }
  const place = { root: repo, hostRoot: repo }
  const start = (attempt = 'boot') =>
    bringLabUp(
      { now: () => now, sleep: async () => {} },
      {
        ...{ attempt, engine, boot, lab: run, override: OVERRIDE, model, deadline: 300_000 },
        ...{ recreate: false, seeded: new Set(), place },
      },
    )
  const why = (started, attempt = 'boot') =>
    diagnoseFailedUp({ platform: 'linux', env: {} }, engine, {
      ...{ attempt, home: top, repo, shown: '.kovo/lab.compose.yml', model, override: OVERRIDE },
      ...{
        lab: run,
        up: started.up,
        saved: started.saved,
        waitedMs: started.waitedMs,
        boot,
        signIn: { kind: 'off' },
      },
      ...{ secrets: { lab: [], clerk: [], clerkFrom: '' }, supabase: { kind: 'off' } },
    })
  return { start, why, ups }
}
const UP = { kind: 'up', refilled: false, doubts: [] }

const SAVED = { after: 'save', says: LOST }

test('a file saved while its container started: Kovo starts again, without the seed that is done', async t => {
  for (const attempt of ['boot', 'restart']) {
    const alone = lab(t, [SAVED])
    assert.deepEqual(await alone.start(attempt), UP)
    assert.deepEqual(alone.ups, [['web'], ['web']], attempt)
    const seeded = lab(t, [SAVED, SAVED, SAVED], { oneTime: true })
    assert.deepEqual(await seeded.start(attempt), UP)
    assert.deepEqual(seeded.ups, [['migrate', 'web'], ['web'], ['web'], ['web']], attempt)
  }
})

test('a file that was deleted and made anew while Docker looked for it is the same', async t => {
  const { start, ups } = lab(t, [{ after: 'remake', says: MISSING }])
  assert.deepEqual(await start(), UP)
  assert.equal(ups.length, 2)
})

test('a file that is saved all the time: the time of the start ends it, and the lab file is not blamed', async t => {
  const { start, why, ups } = lab(t, [SAVED], { always: true })
  const started = await start()
  assert.deepEqual([started.kind, started.saved], ['failed', 'seed.json'])
  assert.equal(ups.length, 300_000 / 20_000)
  const said = await why(started)
  assert.equal(said.fixBy, 'kovo')
  assert.match(said.hint, /seed\.json was saved again each time Docker started web/)
  assert.match(said.hint, /not a mistake in the lab file.*Stop what writes seed\.json/)
  assert.doesNotMatch(said.hint, /Fix web/)
})

test('a file that is missing, or that nobody replaced, gets no other start and the message of before', async t => {
  for (const refusal of [
    { after: 'remove', says: MISSING },
    { after: 'remove', says: LOST },
    { after: 'leave', says: LOST },
  ]) {
    const { start, why, ups } = lab(t, [refusal])
    const started = await start()
    assert.deepEqual([started.kind, started.saved, ups.length], ['failed', null, 1])
    const said = await why(started)
    assert.equal(said.fixBy, 'compose_file')
    assert.match(said.hint, /no such file or directory.*Fix web in \.kovo\/lab\.compose\.yml/s)
  }
})

test('a file that leads out of the app by then is never tried again', async t => {
  for (const [says, oneTime] of [
    [OUTSIDE, false],
    [OUTSIDE, true],
    [LOST, false],
    [LOST, true],
  ]) {
    const { start, why, ups } = lab(t, [{ after: 'leadOut', says }], { oneTime })
    const started = await start()
    assert.deepEqual([started.kind, started.saved, ups.length], ['failed', null, 1])
    const said = await why(started)
    assert.equal(said.fixBy, 'compose_file')
    assert.match(said.hint, /Fix web in/)
  }
  // Saved during the first start, and a link out of the app at the second.
  const { start, ups } = lab(t, [SAVED, { after: 'leadOut', says: OUTSIDE }])
  assert.equal((await start()).kind, 'failed')
  assert.equal(ups.length, 2)
})
