// @no-compile-cache: copies of the CLI, each at a path of its own, would leave 2,900 entries per run
/**
 * Two updates in a row, with the clock of Docker set back or ahead at any point, and in any drawn order of what can go wrong: what Kovo
 * says stays true, and no earlier work is lost. KOVO_UPDATE_ORDER_FIRST and KOVO_UPDATE_ORDERS choose other orders.
 *
 * The computer, its fake Docker and the real database are those of helpers/upgrade-computer.mjs.
 */
import assert from 'node:assert/strict'
import {
  cpSync,
  existsSync,
  readFileSync,
  rmSync,
  statSync,
  truncateSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import {
  changeStoreForm,
  lookAtStore,
  serverListens,
} from '../src/server/storage/store-before-migration.ts'
import { openSqliteDatabase } from '../src/server/storage/store-session.ts'
import {
  commands,
  followFirst,
  HOUR,
  linesIn,
  N,
  saysWhatIs,
  threeVersions,
  UNSEEN,
  versionIn,
} from './helpers/upgrade-computer.mjs'

/**
 * What is done with 0.0.7, 0.0.8 and 0.0.9, and what has to be true at the end. `step` stands at each point where the clock of Docker's
 * computer can be set, and so does each start of a server, between the look of the command and the change of the database.
 */
const CLOCK_CASES = {
  'a failed 0.0.9 after a healthy 0.0.8 finds the copy that it made': async (pc, step) => {
    await usedFor(pc, pc.second, step)
    pc.docker.sick = true
    const failed = await pc.third.json()
    step()
    saysWhatIs(pc, failed, N - 1, failed.data.message)
    assert.doesNotMatch(failed.data.message, /worked since/)
    assert.equal((await followFirst(pc.third, failed)).version, '0.0.8')
    assert.deepEqual([pc.form(), pc.name()], [N - 1, 'work of 0.0.8'])
  },
  '--back from a healthy 0.0.9 keeps the work of 0.0.8': async (pc, step) => {
    // Without the row that tells of it, the copy from before 0.0.8 is still there.
    await usedFor(pc, pc.second, step, false)
    assert.equal((await pc.third.json()).status, 'ok')
    step()
    pc.work('work of 0.0.9', true)
    step()
    const back = await pc.third.json({ back: true, yes: true })
    assert.match(back.data.message, /KOVO_INSTALL_REF=v0\.0\.8/)
    assert.deepEqual([pc.form(), pc.name()], [N - 1, 'work of 0.0.8'])
  },
  'a first start that fails has not worked, whatever was done before it, also at a second try':
    async (pc, step) => {
      await usedFor(pc, pc.second, step)
      pc.docker.sick = true
      for (const tries of [1, 2]) {
        const failed = await pc.third.json()
        step()
        assert.match(failed.data.message, /To go back, run/, `${tries}`)
        assert.doesNotMatch(failed.data.message, /worked since/, `${tries}`)
        // Docker starts the server of this version again by itself, and it fails again.
        pc.docker.on = false
      }
    },
  'a version that has worked, and that nobody saw, has': async (pc, step) => {
    await pc.second.json({ wait: false })
    step()
    pc.docker.sick = true
    assert.match((await pc.second.json()).data.message, /This version may have worked since/)
    step()
    pc.work('work of 0.0.8', true)
    step()
    assert.match((await pc.second.json()).data.message, /This version has worked since/)
  },
  'nobody has looked, and nobody knows the version before: --back finds the copy': async (
    pc,
    step,
  ) => {
    pc.second.writeState(pc.second.home, { server: null })
    pc.work('work of 0.0.7', true)
    step()
    pc.docker.lookFails = true
    await pc.second.json({ wait: false })
    pc.docker.lookFails = false
    step()
    const back = await pc.second.json({ back: true, yes: true })
    assert.equal(back.status, 'ok', back.data.message)
    assert.deepEqual([pc.form(), pc.name()], [N - 2, 'work of 0.0.7'])
  },
}
/** An update that works, and work in Kovo after it; `isSeen`: as in `work`. */
async function usedFor(pc, kovo, step, isSeen = true) {
  assert.equal((await kovo.json()).status, 'ok')
  step()
  pc.work('work of 0.0.8', isSeen)
  step()
}

test('the clock of Docker is set back or ahead at any point of an update: what Kovo says stays true, and no work is lost', async t => {
  const now = Date.now()
  t.mock.timers.enable({ apis: ['Date'], now })
  t.mock.method(console, 'error', () => {})
  const pc = await threeVersions(t)
  for (const [what, steps] of Object.entries(CLOCK_CASES)) {
    let points = 1
    for (let at = 0; at < points; at += 1)
      for (const by of [-3 * HOUR, 3 * HOUR]) {
        t.mock.timers.setTime(now)
        pc.reset(N - 2, N - 1, N)
        let point = 0
        const step = () => {
          t.mock.timers.tick(60_000)
          if (point === at) t.mock.timers.setTime(Date.now() + by)
          point += 1
        }
        pc.docker.onStart = step
        await steps(pc, step).catch(error => {
          throw new Error(`${what}, ${by / HOUR} hours at point ${at}`, { cause: error })
        })
        points = point
      }
    assert.ok(points > 2, what)
  }
})

/** Numbers from 0 to 1 that are the same for the same seed (mulberry32). */
function drawn(seed) {
  let state = seed
  return () => {
    state = (state + 0x6d2b79f5) | 0
    let t = Math.imul(state ^ (state >>> 15), 1 | state)
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t
    return ((t ^ (t >>> 14)) >>> 0) / 2 ** 32
  }
}

/** A fault of the disk in a file: in all of it but the first page, in all of it, or its second half is gone. The time stays. */
function damage(file, how) {
  const { size, atime, mtime } = statSync(file)
  if (how === 'cut') truncateSync(file, Math.floor(size / 2))
  else {
    const from = how === 'pages' ? 4096 : 0
    writeFileSync(file, readFileSync(file).fill(0xff, from))
  }
  utimesSync(file, atime, mtime)
}

/**
 * One computer with Kovo 0.0.7, on which 0.0.8 and then 0.0.9 are started in a drawn order of what can happen, and then any of the three
 * again, up to four times. Between those the user goes back with Kovo, puts a backup of the database back by hand, or a copy gets damaged.
 * `is` is what is true there, whatever Kovo says. After each start that did not work, the user follows the first line that the answer
 * names; then the computer is put back to before that, and goes on.
 */
async function drawOrder(t, pc, seed, count) {
  const random = drawn(seed)
  const one = (...of) => of[Math.floor(random() * of.length)]
  const { docker } = pc
  /** The clock of the computer on which Docker runs is set, ahead or back. The one of this computer goes on. */
  const jump = () => {
    const by = Math.floor((random() - 0.5) * 200 * HOUR)
    t.mock.timers.setTime(Date.now() + by)
    docker.clock -= by
  }
  const pass = () => {
    t.mock.timers.tick(HOUR + Math.floor(random() * 50 * HOUR))
    jump()
  }
  const forms = { '0.0.7': N - 5 }
  forms['0.0.8'] = forms['0.0.7'] + one(0, 1)
  forms['0.0.9'] = forms['0.0.8'] + one(0, 1)
  pc.reset(...Object.values(forms))
  const isKnown = one(true, true, true, false)
  const ranAs = pc.second.saved()
  // As a Kovo from before the server pin left it, or one that saw its server healthy.
  if (!isKnown) pc.second.writeState(pc.second.home, { server: null })
  else if (one(true, false)) pc.second.writeState(pc.second.home, { worked: ranAs.server.pinned })
  // What an older Kovo wrote of the updates before: nothing, one that it took for open and that is long over, or the server itself.
  const pinOf = version => ({ kind: 'release', tag: `v${version}` })
  const old = one(
    null,
    { from: N - 6, byForm: { [N - 6]: pinOf('0.0.7-rc.1') } },
    {
      from: null,
      byForm: { [N - 6]: pinOf('0.0.7-rc.1'), [N - 5]: pinOf('0.0.7') },
      ranLast: null,
    },
  )
  if (isKnown && old !== null) pc.second.writeState(pc.second.home, { formerServers: old })
  Object.assign(docker, { ran: 'v0.0.7', on: one(true, false), clock: one(-9, 0, 9) * HOUR })
  docker.onCall = () => one(true, false, false) && jump()
  const kovos = { '0.0.7': pc.first, '0.0.8': pc.second, '0.0.9': pc.third }
  const is = {
    healthy: docker.on,
    begun: ['0.0.7'],
    /**
     * The starts of a version over another one that nobody took back. `before`: the database right before the last one that could change it;
     * null: not one. `isBlind`: nobody could look then.
     */
    starts: [{ version: '0.0.7', before: null, isBlind: false }],
    get before() {
      return is.starts.at(-1).before
    },
    get isBlind() {
      return is.starts.at(-1).isBlind || is.isStale
    },
    /** Nobody looked after a database was put back by hand: Kovo goes by what it saw before that. */
    get isStale() {
      return is.wasBlind && is.wasReplaced
    },
    seen: [],
    served: ['0.0.7'],
    worked: ['0.0.7'],
    backups: [],
    /** At any start: then a server can have no form on record. */
    wasBlind: false,
    /** The version that the last way back named. */
    advised: null,
  }
  const steps = [`forms ${Object.values(forms)}, ${isKnown ? '' : 'pin unknown, '}on ${docker.on}`]
  const records = () => {
    const { tag, server, servers = [] } = pc.second.saved()
    const text = servers.map(run => `${run.pin.tag} ${run.form}>${run.reads} ${run.known}`)
    return `records ${text.join(', ')}; tried ${tag}, started ${server?.pinned.tag}`
  }
  const about = answer =>
    `order ${seed}: ${steps.join('; ')}\n${answer?.data.message}\n${records()}`
  const work = who => {
    if (!is.healthy || !one(true, false)) return
    pass()
    pc.sql(`UPDATE workspaces SET name = name || ', ${who}'`)
    if (one(true, false)) {
      const row = `'${who} ${Date.now()}', id, '', '{}', ${Date.now()}`
      pc.sql(`INSERT INTO operations SELECT ${row} FROM workspaces`)
      is.worked.push(who)
    }
    steps.push(`work of ${who}`)
  }
  const more = () => ({ serverUp: docker.on && is.healthy })
  const copies = () => {
    const look = lookAtStore(docker.data)
    return [look.copy, look.older].filter(Boolean)
  }
  const when = at => `${new Date(at).toISOString().slice(0, 16).replace('T', ' ')} UTC`

  /** Every sentence of an answer about the failed `version` is true. */
  const isTrue = (version, answer) => {
    const { message } = answer.data
    const holds = (pattern, fact) => {
      const said = [...message.matchAll(pattern)]
      for (const match of said) assert.ok(fact(...match.slice(1)), `${match[0]}\n${about(answer)}`)
      return said.length > 0
    }
    // Where nobody could look, and a database was put back by hand too, its form can be taken for the one of another version.
    const isOf = (copy, tag) => copy.form === forms[tag.slice(1)] || is.isStale
    const isChanged =
      !is.isReplaced &&
      is.starts.at(-1).version === version &&
      is.before !== null &&
      pc.form() !== is.before.form
    // A backup of the form of this version is from after its change.
    holds(
      /The update changed Kovo's database/g,
      () => isChanged || ((is.isReplaced || is.isStale) && pc.form() === forms[version]),
    )
    holds(
      /The update (?:did not change|has not changed) Kovo's database/g,
      () => is.isStale || !isChanged,
    )
    holds(/This start (?:did not change|has not changed)/g, () => pc.form() === is.formAtStart)
    holds(/This update did not change Kovo's database/g, () => is.isStale || !isChanged)
    holds(/there is no copy (?:of an older|from before)/gi, () => copies().length === 0)
    holds(/copy of (\S+ \S+ UTC), from before the update, is damaged/g, at =>
      copies().some(copy => when(copy.madeAt) === at && copy.since === 'unknown'),
    )
    holds(
      /The version before can open the database as it is|going back needs no more than the version before/g,
      () => !isKnown || is.begun.some(other => other !== version && pc.opens(other)),
    )
    holds(
      /Kovo knows no other version that ran here and can open/g,
      () =>
        !is.begun.some(other => other !== version && forms[other] === pc.form()) ||
        is.wasBlind ||
        is.wasReplaced ||
        !isKnown,
    )
    holds(/There is no copy from this update to go back to/g, () => is.isStale || !isChanged)
    holds(/Kovo stopped the new server|only stopped its server/g, () => !docker.on)
    holds(/Kovo (v\S+) can open the database as it is, with nothing lost/g, tag =>
      pc.opens(tag.slice(1)),
    )
    holds(/the (?:copy|one) of (\S+ \S+ UTC)/g, at =>
      copies().some(copy => when(copy.madeAt) === at),
    )
    holds(/copy of (\S+ \S+ UTC), from before the update from Kovo (v\S+?)\. /g, (at, tag) =>
      copies().some(copy => when(copy.madeAt) === at && isOf(copy, tag)),
    )
    holds(
      /back as it was on (\S+ \S+ UTC), before the update(?: from Kovo (v\S+?))?\. /g,
      (at, tag) =>
        copies().some(copy => when(copy.madeAt) === at && (tag === undefined || isOf(copy, tag))),
    )
    holds(
      /Kovo (v\S+) was started after that one, and Kovo did not see whether it worked/g,
      tag =>
        tag !== `v${version}` && is.begun.includes(tag.slice(1)) && !is.seen.includes(tag.slice(1)),
    )
    holds(
      /Kovo (v\S+) was started after that one, and Kovo could not see whether it opens/g,
      tag => tag !== `v${version}` && is.begun.includes(tag.slice(1)) && is.wasBlind,
    )
    holds(/This version has worked since/g, () => is.worked.includes(version))
    holds(/This version may have worked since/g, () => is.served.includes(version))
    for (const [, tag] of message.matchAll(/KOVO_INSTALL_REF=v(\S+)/g))
      assert.ok(
        is.begun.includes(tag) || (tag === '0.0.7-rc.1' && is.wasBlind && old !== null),
        `it never ran: ${tag}\n${about(answer)}`,
      )
    if (
      holds(
        /could not see (?:how its database is|whether this update)/g,
        () => docker.lookFails || is.isBlind,
      )
    )
      count.unseen += 1
    if (/changed nothing/.test(message)) assert.equal(docker.on, docker.wasOn, about(answer))
  }

  const theirs = () => is.begun.find(version => forms[version] === pc.form())
  /** The user does what the answer names first, and what that names, up to a version that opens the database. */
  const follow = async (version, kovo, failed, isTold) => {
    let answer = failed
    const [form, name] = [pc.form(), pc.name()]
    // Who was not told to go back, or only if another version does not open it, gives up what was done after the copy.
    let mayLose = !isTold
    docker.killAt = one(null, null, 1, 2, 3, 4)
    for (;;) {
      const [first] = [...commands(answer), ...linesIn(answer)]
      if (first === undefined && /go on with this version/.test(answer.data.message)) {
        assert.ok(pc.opens(version), about(answer))
        count.stays += 1
        break
      }
      assert.ok(first !== undefined, `nothing is named\n${about(answer)}`)
      if (/ --back /.test(`${first} `)) {
        docker.wasOn = docker.on
        const isKill = docker.killAt !== null
        const said = await kovo.json(
          { back: true, force: true, ...(/ --yes /.test(first) ? { yes: true } : {}) },
          more(),
        )
        steps.push(`--back: ${said.data.message}`)
        if (isKill && docker.killAt === null && /did not go back/.test(said.data.message)) {
          // The user asks once more.
          count.killedBack += 1
          continue
        }
        answer = said
        if (answer.status !== 'ok') isTrue(version, answer)
        continue
      }
      const to = versionIn(first)
      const isUnknown = / image ls /.test(`${first} `)
      if (isUnknown) {
        // A version that was taken back has no record, also when the user put back a database of its form by hand.
        assert.ok(!isKnown || is.wasReplaced, about(answer))
        assert.match(answer.data.message, /does not know which version/)
        count.unknown += 1
      }
      const leadsTo = to ?? (isUnknown ? (isKnown || is.wasReplaced ? theirs() : '0.0.7') : version)
      if (to === undefined && !isUnknown) {
        const isItself =
          /This is Kovo \S+, which fits|going on with this version loses nothing: `kovo up/.test(
            answer.data.message,
          )
        assert.match(first, isItself ? /^kovo up --/ : /^kovo upgrade --/, about(answer))
      }
      if (!pc.opens(leadsTo)) {
        // Nobody could look: the answer says what to do then.
        const [, then] =
          /If that version cannot open the database, run `([^`]+)`/.exec(answer.data.message) ??
          (/Only if that version cannot open the database, go back/.test(answer.data.message)
            ? [0, commands(answer).at(-1)]
            : [])
        if (/cannot open the database, go on with this one/.test(answer.data.message)) {
          assert.ok(is.isBlind && pc.opens(version), about(answer))
          count.second += 1
          break
        }
        assert.ok(then !== undefined && is.isBlind, `${leadsTo} does not open it\n${about(answer)}`)
        count.second += 1
        mayLose = true
        answer = { data: { message: `\`${then}\`` }, remediation: [] }
        continue
      }
      break
    }
    docker.killAt = null
    count.followed += 1
    const isLost = pc.name() !== name && !(mayLose && pc.form() < form)
    if (!is.isLate && is.before !== null && is.starts.at(-1).version === version)
      assert.ok(pc.name().startsWith(is.before.name), `earlier work is lost\n${about(answer)}`)
    assert.ok(!isLost, `work is lost\n${pc.name()}; ${name}\n${about(answer)}`)
  }

  /** What `--back` says first of a version that works: true, and if it is a version, one that opens the database. */
  const asks = async (version, kovo) => {
    copyAll(keep)
    const { on } = docker
    Object.assign(docker, { lookFails: false, wasOn: on })
    const question = await kovo.json({ back: true, force: true }, more())
    steps.push(`question: ${question.data.message}`)
    isTrue(version, question)
    const [first = ''] = [...commands(question), ...linesIn(question)]
    const to = versionIn(first)
    const isDoubted =
      is.isBlind && /[Ii]f that version cannot open the database/.test(question.data.message)
    if (to !== undefined && !isDoubted)
      assert.ok(pc.opens(to), `${to} does not open it\n${about(question)}`)
    if (/ image ls /.test(first) && !isDoubted)
      assert.ok(!isKnown && pc.opens('0.0.7'), about(question))
    steps.pop()
    count.asked += 1
    docker.on = on
    copyAll(keep.map(([from, to]) => [to, from]))
  }

  /** A version that changed the database works, and the user goes back all the same: only what was done since its update is lost. */
  const takesBack = async (version, kovo) => {
    if (is.before === null || pc.form() === is.before.form) return
    // A later update can have removed the copy of a version that comes back, and a fault of the disk can be in it.
    const [copy] = copies()
    if (is.isLate && (copy?.form !== is.before.form || copy.since === 'unknown')) return
    // Then Kovo goes by the form from before the backup, and leaves the database as it is.
    if (is.isStale) return
    copyAll(keep)
    const { on } = docker
    docker.lookFails = false
    const back = await kovo.json({ back: true, yes: true, force: true }, more())
    assert.equal(back.status, 'ok', about(back))
    assert.deepEqual([pc.form(), pc.name()], [is.before.form, is.before.name], about(back))
    count.back += 1
    docker.on = on
    copyAll(keep.map(([from, to]) => [to, from]))
  }

  const keep = pc.folders.map(([folder]) => [folder, `${folder}-kept`])
  const copyAll = pairs => {
    for (const [from, to] of pairs) {
      rmSync(to, { recursive: true, force: true })
      cpSync(from, to, { recursive: true, preserveTimestamps: true })
    }
  }
  const listens = () => {
    const client = openSqliteDatabase(pc.path)
    serverListens(client)
    client.close()
  }
  const stops = () => (Object.assign(docker, { on: false }), (is.healthy = false))
  const spoil = () => {
    const copy = one(...copies())
    if (copy === undefined) return
    const how = one('pages', 'all', 'cut')
    damage(join(docker.data, copy.file), how)
    is.isLate = true
    steps.push(`the copy of form ${copy.form} is damaged: ${how}`)
    count.damaged += 1
  }
  /** What the user, or the disk, does between two starts. */
  const between = async () => {
    const what = one('nothing', 'back', 'back', 'by hand', 'damage')
    if (what === 'damage') spoil()
    if (what === 'by hand' && is.backups.length > 0) {
      const backup = one(...is.backups)
      stops()
      for (const end of ['', '-wal', '-shm']) rmSync(`${pc.path}${end}`, { force: true })
      cpSync(backup.file, pc.path, { preserveTimestamps: one(true, false) })
      steps.push(`a backup of form ${backup.form} is put back by hand`)
      is.isReplaced = is.wasReplaced = true
      count.byHand += 1
    }
    if (what !== 'back') return
    const version = is.begun.at(-1)
    for (const killAt of one([null], [null], [1, null], [2, null], [3, null], [4, null])) {
      Object.assign(docker, { lookFails: false, killAt, wasOn: docker.on })
      const back = await kovos[version].json({ back: true, yes: true, force: true }, more())
      const isKilled = killAt !== null && docker.killAt === null
      docker.killAt = null
      steps.push(`${version} --back --yes${isKilled ? ', killed' : ''}: ${back.data.message}`)
      if (!docker.on) is.healthy = false
      if (back.status !== 'ok' && !isKilled) isTrue(version, back)
      const isBack = back.status === 'ok' || /once more: it asks first/.test(back.data.message)
      if (!isBack) continue
      if (is.starts.at(-1).version === version && is.starts.length > 1) is.starts.pop()
      is.advised = versionIn(commands(back)[0] ?? '') ?? null
      if (is.advised !== null) assert.ok(pc.opens(is.advised), about(back))
      count.wentBack += 1
      return
    }
  }

  const rounds = one(2, 3, 4, 5, 6)
  for (let round = 0; round < rounds; round += 1) {
    work(is.begun.at(-1))
    if (round > 1) {
      is.isLate = true
      await between()
    }
    if (one(true, false)) {
      const file = join(dirname(docker.data), `backup-${is.backups.length}.sqlite`)
      assert.ok(!existsSync(`${pc.path}-wal`))
      cpSync(pc.path, file, { preserveTimestamps: true })
      is.backups.push({ file, form: pc.form() })
    }
    const fitting = Object.keys(kovos).filter(version => pc.opens(version))
    const version =
      ['0.0.8', '0.0.9'][round] ??
      (fitting.includes(is.advised) && one(true, false) ? is.advised : one(...fitting))
    is.advised = null
    const kovo = kovos[version]
    const tries = one(1, 2)
    for (let i = 0; i < tries; i += 1) {
      if (one(true, false)) stops()
      pass()
      const isLastOne = round === rounds - 1 && i === tries - 1
      const ends = one(...(isLastOne ? [] : ['works', 'works']), 'before', 'in', 'after', 'killed')
      const upFails = one(true, false, false, false)
      const unseen = upFails ? 'wait' : one('wait', '--no-wait', 'Ctrl-C in the wait')
      const look = one('well', 'well', 'fails before', 'fails')
      const killAt = ends === 'killed' ? 1 + Math.floor(random() * 12) : null
      steps.push(
        `${version}: ${ends}${killAt ?? ''}, ${unseen}, look ${look}${upFails ? ', up fails' : ''}, on ${docker.on}`,
      )
      if (is.healthy && docker.ran === `v${version}`) is.seen.push(version)
      const before = { form: pc.form(), name: pc.name() }
      is.formAtStart = before.form
      const isQuiet = { stdout: '', stderr: '' }
      Object.assign(docker, { upFails, lookFails: look !== 'well' })
      // Ctrl-C comes before the server is healthy, also when it gets so later.
      Object.assign(docker, {
        sick: ends !== 'works' || unseen === 'Ctrl-C in the wait',
        changes: ends === 'works' || ends === 'after' || ends === 'killed',
        says: null,
        after: 0,
        startsAgain: ends === 'killed' && one(true, false),
      })
      docker.onStart = () => {
        docker.killAt = killAt
        count.killed += killAt === null ? 0 : 1
        const last = is.starts.at(-1)
        const isBlind = look !== 'well'
        is.wasBlind ||= isBlind
        if (last.version !== version) {
          is.starts.push({ version, before, isBlind })
        } else if (
          before.form !== forms[version] &&
          (is.isReplaced || last.before?.form !== before.form)
        )
          Object.assign(last, { before, isBlind })
        is.isReplaced = false
        if (is.begun.at(-1) !== version) {
          is.begun.push(version)
          is.starts.at(-1).isBlind ||= isBlind
          // What is said of a version is about its last start.
          is.seen = is.seen.filter(seen => seen !== version)
        }
        docker.lookFails = look === 'fails'
        if (ends !== 'in' || forms[version] === before.form) return
        const client = openSqliteDatabase(pc.path)
        const up = () => assert.fail('a crash')
        assert.throws(() =>
          changeStoreForm(client, pc.path, [{ version: forms[version], name: 'x', up }]),
        )
        client.close()
      }
      const starts = UNSEEN[unseen] ?? ((to, flags) => to.json(flags, more()))
      let failed = await starts(
        {
          ...kovo,
          json: (flags, given) => kovo.json({ force: true, ...flags }, { ...more(), ...given }),
        },
        {},
      )
      const hasBegun = !upFails
      if (hasBegun) is.healthy = ends === 'works'
      Object.assign(docker, { upFails: false, onStart: () => {}, says: isQuiet })
      Object.assign(docker, { killAt: null, startsAgain: false })
      if (ends === 'works' && hasBegun) {
        // It listens after the command was cut off.
        if (unseen === 'Ctrl-C in the wait') listens()
        is.served.push(version)
        await asks(version, kovo)
        await takesBack(version, kovo)
        if (unseen === 'wait') {
          assert.equal(failed.status, 'ok', about(failed))
          is.seen.push(version)
          break
        }
        work(version)
        continue
      }
      count.failures += 1
      const wasOn = docker.on
      copyAll(keep)
      // Whoever did not wait, and whose Docker failed, asks for the way back.
      const isAnswer = unseen === 'wait' && hasBegun
      // A start that fails after the version has worked is no failed update.
      if (
        isAnswer &&
        commands(failed).length === 0 &&
        !/Kovo's database/.test(failed.data.message)
      ) {
        count.worked += 1
        assert.equal(failed.status, 'error', about(failed))
        assert.ok(is.served.includes(version) && pc.opens(version), about(failed))
        assert.doesNotMatch(failed.data.message, /--back|the version before/, about(failed))
        continue
      }
      assert.ok(is.isLate || !isAnswer || is.seen.at(-1) !== version, about(failed))
      if (isAnswer) {
        assert.equal(failed.status, 'error', about(failed))
        isTrue(version, failed)
      } else failed = { data: { message: '`kovo upgrade --back --dir x`' }, remediation: [] }
      docker.lookFails = false
      const held = { healthy: is.healthy, steps: steps.length }
      if (isAnswer && one(true, false, false, false)) spoil()
      await follow(version, kovo, failed, isAnswer)
      steps.length = held.steps
      is.healthy = held.healthy
      docker.on = wasOn
      copyAll(keep.map(([from, to]) => [to, from]))
    }
  }
}

test('in any order of what can go wrong in two updates, with a clock that is set ahead and back at any time, the first line that a failed one names leads to a version that opens the database, and no earlier work is lost', async t => {
  const first = Number(process.env.KOVO_UPDATE_ORDER_FIRST ?? 1)
  const orders = Number(process.env.KOVO_UPDATE_ORDERS ?? 40)
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() })
  t.mock.method(console, 'error', () => {})
  const pc = await threeVersions(t)
  const count = { failures: 0, followed: 0, second: 0, unseen: 0, unknown: 0, worked: 0, back: 0 }
  Object.assign(count, { asked: 0, stays: 0, wentBack: 0, byHand: 0, damaged: 0, killed: 0 })
  Object.assign(count, { killedBack: 0 })
  const wrong = []
  for (let seed = first; seed < first + orders; seed += 1)
    await drawOrder(t, pc, seed, count).catch(error => wrong.push(error))
  t.diagnostic(JSON.stringify({ orders, ...count, wrong: wrong.length }))
  assert.equal(
    wrong.length,
    0,
    wrong
      .slice(0, 5)
      .map(error => error.stack)
      .join('\n\n'),
  )
})
