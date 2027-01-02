// @no-compile-cache: copies of the CLI, each at a path of its own, would leave 9,700 entries per run
/**
 * Two updates in a row, 0.0.7 to 0.0.8 to 0.0.9, of which nobody saw some work or some never did: which version a failed `kovo upgrade`
 * and `kovo upgrade --back` name, that it opens the database, and what the records tell of the servers that ran.
 *
 * The computer, its fake Docker and the real database are those of helpers/upgrade-computer.mjs.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  commands,
  computer,
  followFirst,
  HOUR,
  N,
  PLACED,
  RELEASE,
  saysWhatIs,
  threeVersions,
  UNSEEN,
  wordsOf,
} from './helpers/upgrade-computer.mjs'

/** The forms of 0.0.7, 0.0.8 and 0.0.9; `first`: the version that the first line leads to. */
const WORKED = {
  'both changed the form': { forms: [N - 2, N - 1, N], first: '0.0.8' },
  'only 0.0.8 changed the form': { forms: [N - 1, N, N], first: '0.0.8' },
  // Nothing tells 0.0.8 from one that never got to the database. Both open it, so the one that surely did comes first.
  'only 0.0.9 changed the form': { forms: [N - 1, N - 1, N], first: '0.0.7', also: '0.0.8' },
  'none changed the form': { forms: [N, N, N], first: '0.0.7', also: '0.0.8' },
}

test('after an update that nobody saw work, and that was used for weeks, a failed one is taken back with all work kept', async t => {
  const pc = await threeVersions(t)
  const words = wordsOf(t).slice(0, 2).join('')
  for (const [unseen, updates] of Object.entries(UNSEEN))
    for (const [what, { forms, first, also }] of Object.entries(WORKED))
      for (const isSeen of [true, false]) {
        const about = `${unseen}, ${what}, ${isSeen ? 'used lately' : 'used long ago'}`
        pc.reset(...forms)
        // Its wait ends while it is at work on the database; that goes on, and then the server works.
        const isSlow = unseen === 'a wait that ran out'
        const slow = { sick: true, after: Infinity, says: { stdout: '', stderr: words } }
        if (isSlow) Object.assign(pc.docker, slow)
        else if (unseen !== '--no-wait') pc.docker.sick = true
        await updates(pc.second)
        assert.equal(pc.second.saved().worked, null, `${about}: nobody saw it`)
        pc.work('work of 0.0.8', isSeen)
        Object.assign(pc.docker, { on: false, sick: true, after: 0, says: null })

        const failed = await pc.third.json()
        assert.equal(failed.status, 'error', about)
        saysWhatIs(pc, failed, forms[1], about)
        const { version, answer } = await followFirst(pc.third, failed)
        assert.equal(version, first, `${about}: ${answer.data.message}`)
        assert.equal(pc.name(), 'work of 0.0.8', about)
        assert.ok(pc.opens(version), about)
        if (also) {
          assert.ok(answer.data.message.includes(`KOVO_INSTALL_REF=v${also}`), about)
          assert.ok(pc.opens(also), about)
        }
        // The version before 0.0.8 is no way to go once 0.0.8 is known to have worked.
        if (isSeen && first === '0.0.8') assert.doesNotMatch(failed.data.message, /v0\.0\.7/, about)
      }
})

test('two updates in a row that never work: the version before both, and its copy, can still be reached, after the one that loses nothing', async t => {
  const pc = await threeVersions(t)
  for (const [unseen, updates] of Object.entries(UNSEEN))
    for (const [third, fails] of Object.entries(UNSEEN))
      for (const forms of [
        [N - 2, N - 1, N],
        [N - 1, N, N],
      ]) {
        const about = `0.0.8: ${unseen}; 0.0.9: ${third}; ${forms}`
        pc.reset(...forms)
        pc.work('work of 0.0.7', true)
        // It happened before the update.
        pc.sql(`UPDATE operations SET created_at = ${Date.now() - 1000}`)
        pc.docker.sick = true
        await updates(pc.second)
        pc.docker.on = false
        let failed = await fails(pc.third)
        // Whoever did not wait asks for the way back.
        if (third !== 'a wait that ran out') failed = await pc.third.json({ back: true })
        else {
          saysWhatIs(pc, failed, forms[1], about)
          const { message } = failed.data
          assert.match(
            message,
            /Only if Kovo v0\.0\.8 does not work either, run `[^`]* --back[^`]*` twice/,
            about,
          )
          assert.match(
            message,
            /from before the update from Kovo v0\.0\.7\. What was done .* is lost/,
          )
        }
        const one = await followFirst(pc.third, failed)
        assert.deepEqual([one.version, pc.opens('0.0.8')], ['0.0.8', true], about)
        // The version before both: one `--back` more, which asks first.
        let again = one.answer
        if (again === failed && third === 'a wait that ran out')
          again = await pc.third.json({ back: true })
        assert.match(again.data.message, /`[^`]* --back[^`]*` once more: it asks first/, about)
        const question = await pc.third.json({ back: true })
        assert.equal(question.status, 'needs_human', `${about}: ${question.data.message}`)
        assert.match(question.data.message, /v0\.0\.8 can open the database as it is, with nothing/)
        const both = await followFirst(pc.third, question)
        assert.deepEqual([both.version, pc.opens('0.0.7')], ['0.0.7', true], about)
        assert.equal(pc.name(), 'work of 0.0.7', about)
      }
})

test('a version that comes back after a later one was taken back changed the database all the same: --back names what the version before it needs', async t => {
  const pc = await threeVersions(t)
  for (const [last, isTwice] of [
    [N, false],
    [N - 1, false],
    [N - 1, true],
  ]) {
    const about = `0.0.9 has form ${last}${isTwice ? ', and 0.0.8 came back from it once more' : ''}`
    pc.reset(N - 2, N - 1, last)
    assert.equal((await pc.second.json()).status, 'ok')
    pc.docker.sick = true
    await pc.third.json()
    // The user installs 0.0.8 again without `--back` where that is enough, and tries 0.0.9 once more.
    if (isTwice) {
      pc.docker.sick = false
      assert.equal((await pc.second.json()).status, 'ok')
      pc.docker.sick = true
      await pc.third.json()
    }
    await pc.third.json({ back: true, yes: true })
    pc.docker.sick = false
    assert.equal((await pc.second.json()).status, 'ok')
    assert.equal(pc.form(), N - 1, about)

    const question = await pc.second.json({ back: true })
    assert.equal(question.status, 'needs_human', about)
    const { message } = question.data
    assert.match(message, /before the update from Kovo v0\.0\.7/, about)
    assert.doesNotMatch(message, /did not change Kovo's database/, about)
    const { version } = await followFirst(pc.second, question)
    assert.ok(pc.opens(version), `${about}: ${version} does not open it: ${message}`)
  }
})

test('after an update that never got to the database, a failed one names the version before both, which needs no copy from then', async t => {
  const pc = await threeVersions(t)
  for (const [unseen, updates] of Object.entries(UNSEEN))
    for (const changes of [true, false]) {
      const about = `${unseen}, 0.0.9 ${changes ? 'changes' : 'does not change'} the database`
      pc.reset(N - 2, N - 1, N)
      pc.work('work of 0.0.7', true)
      Object.assign(pc.docker, { sick: true, changes: false })
      await updates(pc.second)
      Object.assign(pc.docker, { on: false, changes })
      const failed = await pc.third.json()
      saysWhatIs(pc, failed, N - 2, about)
      const { version } = await followFirst(pc.third, failed)
      assert.deepEqual([version, pc.opens('0.0.7')], ['0.0.7', true], about)
      assert.equal(pc.name(), 'work of 0.0.7', about)
    }
})

test('a version that nobody saw work fails weeks after its update: going on with it comes first, and --back is named with what it loses', async t => {
  const pc = await threeVersions(t)
  for (const isSeen of [true, false])
    for (const stopFails of [false, true]) {
      pc.reset(N - 1, N, N)
      await pc.second.json({ wait: false })
      pc.work('work of 0.0.8', isSeen)
      Object.assign(pc.docker, { on: false, sick: true, stopFails })
      const failed = await pc.second.json()
      pc.docker.stopFails = false
      assert.deepEqual(commands(failed), [`kovo upgrade --dir ${pc.second.home} --json`])
      const { message } = failed.data
      assert.match(
        message,
        isSeen ? /This version has worked since/ : /This version may have worked/,
      )
      assert.match(message, /going on with it loses nothing.* --back.* since then is lost/)
      assert.equal(pc.name(), 'work of 0.0.8')
    }
})

test('an update whose start Docker failed never ran: the one after it leads to the version before both', async t => {
  const pc = await threeVersions(t)
  for (const worked of [true, false]) {
    pc.reset(N - 1, N, N)
    // `docker compose up` fails before it touches the server of 0.0.7, which goes on.
    Object.assign(pc.docker, { ran: 'v0.0.7', on: true, upFails: true })
    const second = await pc.second.json({ force: true }, { serverUp: worked })
    assert.equal(second.status, 'error')
    assert.equal(pc.second.saved().server.pinned.tag, 'v0.0.7')
    Object.assign(pc.docker, { upFails: false, sick: true })
    const failed = await pc.third.json({ force: true }, { serverUp: worked })
    const { version, answer } = await followFirst(pc.third, failed)
    assert.equal(version, '0.0.7', answer.data.message)
    assert.doesNotMatch(answer.data.message, /v0\.0\.8/)
    assert.equal(pc.third.saved().servers[0].known, worked ? 'worked' : 'opened')
  }
})

test('the server moved to 0.0.9 and the installed 0.0.8 then started its own in vain: 0.0.9 gets out of it, with all work kept', async t => {
  const pc = await threeVersions(t)
  for (const up of [false, true]) {
    pc.reset(N - 2, N - 1, N)
    assert.equal((await pc.third.json()).status, 'ok')
    pc.work('work of 0.0.9', true)
    // An older Kovo does not look at the database before it starts its server.
    Object.assign(pc.docker, { on: false, sick: true, changes: false, lookFails: true })
    const { error } = await pc.second.upgrade({}, { up: true })
    assert.match(error.message, /did not become healthy/)
    assert.equal(pc.second.saved().tag, 'v0.0.8')

    Object.assign(pc.docker, { on: false, sick: false, changes: true, lookFails: false })
    if (up) assert.equal((await pc.third.upgrade({}, { up })).error, null)
    else assert.equal((await pc.third.json()).status, 'ok')
    assert.equal(pc.third.saved().tag, 'v0.0.9')
    assert.deepEqual([pc.form(), pc.name()], [N, 'work of 0.0.9'])
  }
})

test('nobody could look at the database before an update: the forms of the servers before it tell that the update changed it', async t => {
  const now = Date.now()
  t.mock.timers.enable({ apis: ['Date'], now })
  const pc = await threeVersions(t)
  for (const ahead of [0, 3])
    for (const changes of [true, false])
      for (const tries of [1, 2]) {
        const about = `${changes ? 'changed' : 'not changed'}, ${tries} tries, ${ahead} hours ahead`
        pc.reset(N - 2, N - 1, N)
        // This computer is a day ahead of the one on which Docker runs, and that one was ahead until after the first update.
        pc.docker.clock = 24 * HOUR
        t.mock.timers.setTime(now + ahead * HOUR)
        await pc.second.json({ wait: false })
        pc.work('work of 0.0.8', true)
        t.mock.timers.setTime(now)
        Object.assign(pc.docker, { on: false, lookFails: true, sick: true, changes })
        pc.docker.onStart = () => void (pc.docker.lookFails = false)
        pc.docker.upFails = tries === 2
        let failed = await pc.third.json()
        Object.assign(pc.docker, { lookFails: false, upFails: false })
        if (tries === 2) failed = await pc.third.json()
        pc.docker.onStart = () => {}
        saysWhatIs(pc, failed, N - 1, about)
        const { version } = await followFirst(pc.third, failed)
        assert.deepEqual([version, pc.name()], ['0.0.8', 'work of 0.0.8'], about)
        assert.ok(pc.opens(version), about)
      }
  Object.assign(pc.docker, { clock: 0 })
})

test('nobody knows the pin of the server before: no version is named for it, and the answer says how to find it', async t => {
  const pc = await threeVersions(t)
  pc.reset(N - 1, N, N)
  // A tag, and no verified server, of a Kovo that writes down the one that it verified.
  pc.second.writeState(pc.second.home, { server: null })
  Object.assign(pc.docker, { sick: true, changes: false })
  await pc.second.json()
  pc.docker.on = false
  const failed = await pc.third.json()
  assert.doesNotMatch(failed.data.message, /To install/)
  assert.match(failed.data.message, /Kovo does not know which version that was: `docker image ls /)
  assert.deepEqual(commands(failed), ['docker image ls ghcr.io/kovo-sh/kovo'])
})

test('the records tell which servers ran, also with an older Kovo in between, which writes none', async t => {
  const pc = await computer(t, { folder: PLACED, version: RELEASE })
  const { withStartOf } = await pc.load('server-worked.mjs')
  const pin = version => ({ kind: 'release', tag: `v${version}` })
  const look = { kind: 'database', form: 8, reads: 9, copy: null, older: null }
  const nobody = () => false
  const ran = (state, seen = {}) =>
    withStartOf(state, pin(RELEASE), { look, healthy: nobody, ...seen }).map(
      ({ pin: { tag }, reads, form, known }) => [tag, reads, form, known].join(' '),
    )
  const own = `v${RELEASE} 9 8 started`
  const at = version => ({ tag: `v${version}`, server: { pinned: pin(version) } })
  const record = (version, rest) => ({
    pin: pin(version),
    reads: 8,
    form: 7,
    known: 'started',
    ...rest,
  })
  const five = { 8: pin('0.0.7') }

  assert.deepEqual(ran(at('0.0.7')), ['v0.0.7 8  opened', own])
  assert.deepEqual(ran({ ...at('0.0.7'), worked: pin('0.0.7') })[0], 'v0.0.7 8  worked')
  assert.deepEqual(ran({ ...at('0.0.8'), formerServers: { from: 7, byForm: five } }), [
    'v0.0.7 8 8 opened',
    'v0.0.8   started',
    own,
  ])
  // Cut off in its start: only the tag is there.
  assert.deepEqual(ran({ tag: 'v0.0.8', server: { pinned: pin('0.0.7') } }), [
    'v0.0.7 8  opened',
    'v0.0.8   started',
    own,
  ])
  // Two releases whose server never ran leave nothing behind, and one that the database knows of stays.
  // One of today's has no time, and an older one did.
  const servers = [record('0.0.7', { at: 5 }), record('0.0.8', { reads: 9, form: 8 })]
  const cut = { tag: 'v0.0.8', server: { pinned: pin('0.0.7') }, servers }
  assert.deepEqual(ran(cut), ['v0.0.7 8 7 opened', own])
  assert.deepEqual(ran(cut, { look: { ...look, form: 9 } }).slice(0, 2), [
    'v0.0.7 8 7 opened',
    'v0.0.8 9 8 opened',
  ])
  assert.deepEqual(ran({ ...at('0.0.7'), servers }, { healthy: () => true }), [
    'v0.0.8 9 8 started',
    'v0.0.7 8 7 worked',
    own,
  ])
})
