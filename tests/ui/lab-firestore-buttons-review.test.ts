/**
 * UI tier (real Chromium): a review of the rule that lets the pages of a scan save in the lab's Firestore, by somebody who did not write
 * it. Pages save while a proof goes on, go away with a change on its way, leave their channel, send nonsense, and use a token of
 * somebody else. What changed, and when, is read at the emulator behind Kovo's real Firestore server; what a proof is worth is said by
 * the run's own list and the kernel. Without a browser: `tests/lab-firestore-buttons-review.test.ts`. A sign-in meanwhile:
 * `lab-firestore-buttons-review-sign-in.test.ts`.
 *
 * The case with `todo` does not hold; its ticket stands there. Defensive QA verification only: loopback-only benign lab.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { before, test } from 'node:test'
import { chromium } from 'playwright-core'
import type { BrowserRequestGuard } from '../../src/server/boundary/browser/wire-tap-request-guard.ts'
import { HOP_LEASE_ONLY } from '../../src/server/boundary/browser/wire-tap.ts'
import { CANONICAL_LOGIN } from '../../src/server/broker-session-isolation.ts'
import { DATABASE } from '../helpers/firestore-asks.ts'
import { pause, startReview, until } from '../helpers/lab-firestore-buttons-review.ts'
import { PLAIN_LIVE_PAGE } from '../helpers/live-page-test-fakes.ts'
import { UNGUARDED_REQUESTS } from '../helpers/unguarded-requests.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
// A missing browser fails here, by name, and not as a page that shows nothing.
before(async () => {
  const browser = await chromium.launch({ headless: true })
  await browser.close()
})

/** Ends each process of this test's own browsers that shows a page, as a crash does. Gives back how many. */
function killRenderers(): number {
  const parentOf = new Map<number, number>()
  const renderers: number[] = []
  for (const pid of readdirSync('/proc').map(Number).filter(Number.isInteger)) {
    try {
      const status = readFileSync(`/proc/${pid}/stat`, 'utf8')
      parentOf.set(pid, Number(status.slice(status.lastIndexOf(')') + 2).split(' ')[1]))
      if (readFileSync(`/proc/${pid}/cmdline`, 'utf8').includes('--type=renderer'))
        renderers.push(pid)
    } catch {
      // It ended meanwhile.
    }
  }
  const isOwn = (pid: number): boolean => {
    const parent = parentOf.get(pid)
    return parent !== undefined && (parent === process.pid || isOwn(parent))
  }
  const own = renderers.filter(isOwn)
  for (const pid of own) process.kill(pid, 'SIGKILL')
  return own.length
}

/** A guard that lets a page only read, and hears of everything else. */
const onlyReads = (asked: string[]): BrowserRequestGuard => ({
  kind: 'admitted',
  admit: async ({ method, url }) => {
    if (method === 'GET') return
    asked.push(`${method} ${url}`)
    throw new Error('this visit only reads')
  },
  ...{ admitTunnel: async () => undefined, admitClientMessage: async () => undefined },
})
/** As for every write of a page that the broker sends; the limit is older than this rule. */
const LOST =
  'systemic-05bfd04083: when the gate or the server breaks the connection, the mark ends with it, though the server still makes the change'

test('a page of a scan saves, whatever it does with itself meanwhile', async t => {
  const review = await startReview(t)
  const { app, run, emulator, isMade, isOver, at, on, told, tokenOf, waitsToHold, changes } = review
  /** Whether the proof stands in whose time the page did something; before each, one without anything stands. */
  const proves = async (during: () => Promise<unknown>) => {
    assert.equal(await run.proves(async () => {}), 'confirmed', 'without a change it stands')
    return await run.proves(during)
  }

  await t.test(
    'no proof stands in whose time a change was made, wherever the two meet',
    async t => {
      const { page, presses } = await at(
        'ada',
        `for (let i = 0; i < 60; i++) {
        await commits([says('kc_signed/race', 'n' + i)])
        await new Promise(done => setTimeout(done, (i * 7) % 40))
      }
      await tell('saved')`,
      )
      emulator.slow.changeMs = 3
      const count = app.seen.length
      const from = emulator.received().length
      await presses()
      const met = { inside: 0, stood: 0, all: 0 }
      while (app.seen.length === count) {
        const begins = emulator.received().length
        const verdict = await run.proves(() => pause(met.all % 5))
        const order = emulator.received().slice(begins)
        const first = order.findIndex(one => one.path.endsWith('/kc_open/proof'))
        const last = order.findLastIndex(one => one.path.endsWith('/kc_open/proof'))
        const isInside = order.slice(first, last).some(one => one.path.endsWith(':commit'))
        met.all++
        if (isInside) met.inside++
        if (verdict === 'confirmed') met.stood++
        assert.ok(
          !isInside || verdict === 'foreign_mutations_in_window',
          `proof ${met.all}: ${verdict}`,
        )
      }
      emulator.slow.changeMs = 0
      const saved = emulator
        .received()
        .slice(from)
        .filter(one => one.path.endsWith(':commit')).length
      t.diagnostic(
        `${saved} changes, ${met.all} proofs, ${met.inside} with a change in their time, ${met.stood} stood`,
      )
      assert.ok(saved === 60 && met.inside > 0 && met.stood > 0)
      await page.close()
      assert.equal(await run.proves(async () => {}), 'confirmed')
    },
  )

  for (const [what, leaves] of [
    ['closes', (page: Page) => page.close()],
    ['goes elsewhere', (page: Page) => page.goto(on(''))],
  ] as const)
    await t.test(
      `a page that ${what} with its change on the way is marked until it is made`,
      async () => {
        emulator.slow.changeMs = 400
        const path = `kc_signed/${what.split(' ')[0]}`
        const { page, presses } = await at('ada', `await commits([says('${path}', 'x')])`)
        const count = changes().length
        const verdict = await proves(async () => {
          await presses()
          await until(() => changes().length > count)
          await leaves(page)
          assert.ok(!isOver() || isMade(path), 'over before it was made')
        })
        assert.equal(verdict, 'foreign_mutations_in_window')
        await until(isOver)
        assert.ok(isMade(path))
        emulator.slow.changeMs = 0
        await page.close()
        assert.equal(await run.proves(async () => {}), 'confirmed', 'the next one stands')
      },
    )

  await t.test(
    'a page that crashes with its change on the way is marked until it is made',
    async () => {
      emulator.slow.changeMs = 400
      const { page, presses } = await at('ada', "await commits([says('kc_signed/crash', 'x')])")
      const count = changes().length
      const verdict = await proves(async () => {
        await presses()
        await until(() => changes().length > count)
        assert.ok(killRenderers() > 0)
        await pause(50)
        assert.ok(!isOver() || isMade('kc_signed/crash'), 'over before it was made')
      })
      assert.equal(verdict, 'foreign_mutations_in_window')
      await until(isOver)
      assert.ok(isMade('kc_signed/crash'))
      emulator.slow.changeMs = 0
      await page.close()
      assert.ok((await waitsToHold(1_000)) !== null)
    },
  )

  for (const [what, breaks, more] of [
    ['when its connection breaks', async ({ cut }: typeof review) => cut(), { todo: LOST }],
    [
      'when its round is stopped',
      async (_: typeof review, stop: AbortController) => stop.abort(),
      {},
    ],
  ] as const)
    await t.test(`a change on the way ${what} is marked until it is made`, more, async t => {
      const path = `kc_signed/${what.split(' ').at(-1)}`
      const stop = new AbortController()
      const session = await run.runtime.openLivePage('ada', {
        ...PLAIN_LIVE_PAGE,
        ...{ signal: stop.signal, universe: CANONICAL_LOGIN, dialogNonces: () => [] },
        ...{ quiesceOf: HOP_LEASE_ONLY, requestGuard: UNGUARDED_REQUESTS },
        ...{ entry: { kind: 'navigate' }, jar: { jar: 'lease' } },
      })
      t.after(() => (stop.abort(), (emulator.slow.changeMs = 0)))
      await session.goto(on(`await commits([says('${path}', 'x')])`))
      emulator.slow.changeMs = 600
      const count = changes().length
      await session.locator('#go').click()
      await until(() => changes().length > count)
      await breaks(review, stop)
      await pause(100)
      emulator.slow.changeMs = 0
      assert.ok(!isMade(path))
      // A proof that begins now, and in whose time the change is made.
      const verdict = await run.proves(() => until(() => isMade(path)))
      assert.ok(isMade(path))
      t.diagnostic(`the proof in whose time it was made: ${verdict}`)
      assert.equal(verdict, 'foreign_mutations_in_window')
      assert.ok((await until(isOver)) !== null)
      assert.equal(await run.proves(async () => {}), 'confirmed', 'the next one stands')
    })

  await t.test(
    'a page that leaves its channel with a change in it does not keep the data from a proof',
    async t => {
      const { page, presses } = await at(
        'ada',
        "const id = await openWrite(); await sayWrite(id, 1, [says('kc_signed/left', 'x')]); location.href = '/elsewhere'",
      )
      t.after(async () => {
        await page.close()
        assert.ok((await waitsToHold(1_000)) !== null, 'once the page is closed it is free')
      })
      await presses()
      await page.waitForURL(/elsewhere/)
      assert.ok((await until(() => isMade('kc_signed/left'))) !== null)
      // The change was made long ago, and the page is another one.
      await pause(500)
      const verdict = await run.proves(async () => {})
      const waited = await waitsToHold(2_500)
      t.diagnostic(
        `a proof waits for the data: ${waited ?? 'more than 2500'} ms; a proof afterwards: ${verdict}`,
      )
      assert.deepEqual([waited !== null, verdict], [true, 'confirmed'])
    },
  )

  await t.test(
    'a change behind a number that never comes is let go with its page and with its visit',
    async t => {
      const code =
        "await sayWrite(await openWrite(), 2, [says('kc_signed/never', 'x')]); await tell('said')"
      const { page, presses } = await at('ada', code)
      assert.equal(await told(presses), 'said')
      const open = await waitsToHold(300)
      t.diagnostic(`while its page is open a proof waits ${open ?? 'more than 300'} ms`)
      await page.close()
      assert.ok((await waitsToHold(1_000)) !== null)
      const visited = await run.runtime.visitPage(
        'ada',
        `${app.origin}/at-once?${encodeURIComponent(code)}`,
        {
          ...{
            signal: AbortSignal.timeout(30_000),
            universe: CANONICAL_LOGIN,
            requestGuard: UNGUARDED_REQUESTS,
            onCounter: () => undefined,
          },
          attestationNonce: 'buttonsReviewNonce0123456789abcdefABC',
        },
      )
      assert.ok(visited)
      assert.ok((await waitsToHold(1_000)) !== null)
      assert.ok(!isMade('kc_signed/never'))
      assert.ok(isOver())
    },
  )

  await t.test(
    'a page that waits for its turn is let go when its round is stopped, and saves nothing',
    async () => {
      const release = await run.holds()
      const { page, presses, heldBack } = await at(
        'ada',
        "await commits([says('kc_signed/waits', 'x')])",
      )
      const [count, marks] = [changes().length, run.marks().length]
      await presses()
      await pause(200)
      assert.deepEqual([changes().length, run.marks().length], [count, marks])
      await page.close()
      release()
      assert.ok((await waitsToHold(1_000)) !== null)
      await pause(100)
      assert.deepEqual([changes().length, run.marks().length], [count, marks])
      assert.match(heldBack.join(), /in kc_signed in Firestore: the page was closed before that\./)
    },
  )

  await t.test('a visit that only reads changes nothing in any form', async t => {
    const forms = `
      const by = { method: 'POST', headers: signed(idToken) }
      const post = (path, body, more = {}) => fetch(documents + path, { ...by, body: JSON.stringify(body), ...more })
      const fields = { t: { stringValue: 'x' } }
      const writes = [says('kc_signed/read-only', 'x')]
      const id = await openWrite()
      const listen = /"c","([^"]+)"/.exec(await (await opens('Listen', { database: '${DATABASE}',
        addTarget: { targetId: 2, documents: { documents: [nameOf('kc_open/hello')] } } })).text())[1]
      const all = [
        commits(writes), commits([{ delete: nameOf('kc_open/hello') }]), commits(writes, null),
        commits([{ transform: { document: nameOf('kc_signed/read-only'),
          fieldTransforms: [{ fieldPath: 'at', setToServerValue: 'REQUEST_TIME' }] } }]),
        commits([{ ...writes[0], updateTransforms: [{ fieldPath: 'at', setToServerValue: 'REQUEST_TIME' }] }]),
        post(':batchWrite', { writes }), post(':beginTransaction', {}), post(':commit', { writes, transaction: 'AA==' }),
        post(':write', { writes }), post(':batchGet', { documents: [nameOf('kc_open/hello')], newTransaction: { readWrite: {} } }),
        post('/kc_signed', { fields }), post('/kc_signed?documentId=read-only', { fields }),
        post('/kc_signed/read-only', { fields }, { method: 'PATCH' }),
        fetch(documents + '/kc_open/hello', { method: 'DELETE', headers: signed(idToken) }),
        sayWrite(id, 1, writes), sayWrite(id, 5, writes),
        opens('Write', { database: '${DATABASE}', writes }),
        opens('Listen', { database: '${DATABASE}', writes }),
        fetch(at('Listen', 'SID=' + listen + '&AID=0&RID=2'), { method: 'POST', body: form(1, { writes }) }),
        fetch(at('Listen', 'SID=' + id + '&AID=0&RID=2'), { method: 'POST', body: form(1, { writes }) }),
        fetch(at('Write', 'SID=' + id + '&AID=0&RID=3'), { method: 'POST', mode: 'no-cors', keepalive: true, body: form(1, { writes }) }),
      ]
      navigator.sendBeacon(at('Write', 'SID=' + id + '&AID=0&RID=4'), form(1, { writes }))
      const got = await Promise.allSettled(all)
      await tell(got.filter(({ status, value }) => status === 'fulfilled' && value.ok).length + ' of ' + got.length)`
    const [count, marks] = [changes().length, run.marks().length]
    const asked: string[] = []
    const { page, presses, heldBack } = await at('ada', forms, onlyReads(asked))
    assert.equal(await told(presses), '0 of 21', heldBack.join('\n'))
    await page.close()
    const consulted: BrowserRequestGuard = { kind: 'guarded', consult: () => 'proceed' }
    await run.runtime.visitPage('ada', `${app.origin}/at-once?${encodeURIComponent(forms)}`, {
      ...{
        signal: AbortSignal.timeout(30_000),
        universe: CANONICAL_LOGIN,
        requestGuard: consulted,
        onCounter: () => undefined,
      },
      attestationNonce: 'buttonsReviewNonce0123456789abcdefABC',
    })
    await pause(100)
    assert.deepEqual([changes().length, run.marks().length], [count, marks])
    assert.ok(isMade('kc_open/hello') && !isMade('kc_signed/read-only'))
    assert.ok(
      asked.every(one => one.endsWith(':commit')),
      asked.join(),
    )
    t.diagnostic(`told of ${heldBack.length} changes that did not leave`)
    assert.ok(
      heldBack.every(one => !/read-only|hello|eyJ/.test(one)),
      heldBack.join('\n'),
    )
  })

  await t.test('a page acts only for its own account', async () => {
    const ada = tokenOf('ada')
    const tries = `const got = await Promise.all([commits([says('kc_signed/theft', 'x')], '${ada}'),
        openWrite('${ada}').then(id => sayWrite(id, 1, [says('kc_signed/theft', 'x')]))].map(one => one.then(got => got.ok, () => false)))
      await tell(got.join())`
    for (const persona of ['bob', 'anonymous']) {
      const count = changes().length
      const { page, presses } = await at(persona, tries)
      assert.equal(await told(presses), 'false,false', persona)
      await page.close()
      assert.equal(changes().length, count)
    }
    // Each as itself: a visitor without a token, and Bob with his.
    for (const [persona, path] of [
      ['anonymous', 'kc_open/by-visitor'],
      ['bob', 'kc_signed/by-bob'],
    ] as const) {
      const { page, presses } = await at(
        persona,
        `await tell(String((await commits([says('${path}', 'x')])).ok))`,
      )
      assert.equal(await told(presses), 'true')
      await page.close()
      const { authorization } = changes().at(-1) ?? {}
      const sub =
        authorization &&
        JSON.parse(Buffer.from(authorization.split('.')[1] ?? '', 'base64url').toString()).sub
      assert.equal(sub, persona === 'bob' ? 'bob' : undefined)
    }
    const count = changes().length
    const steals = `const got = await Promise.all(['${ada}', null].map(token =>
      commits([says('kc_open/frame', 'x')], token).then(() => 'sent', () => 'refused')))`
    const { page, presses } = await at(
      'ada',
      `
      const frame = Object.assign(document.createElement('iframe'), { src: '/frame' })
      await new Promise(done => { frame.onload = done; document.body.append(frame) })
      const said = new Promise(done => addEventListener('message', done, { once: true }))
      frame.contentWindow.postMessage(${JSON.stringify(steals)}, '*')
      await said
      await tell('framed')`,
    )
    assert.equal(await told(presses), 'framed')
    await page.close()
    assert.equal(changes().length, count)
  })

  await t.test('what a page saved stands nowhere but at the server', async () => {
    const mark = 'Zebra-4711'
    const { page, presses } = await at(
      'ada',
      `await commits([says('kc_signed/evidence', '${mark}')]); await tell('saved')`,
    )
    assert.equal(await told(presses), 'saved')
    await page.close()
    assert.ok(changes().some(({ body }) => JSON.stringify(body).includes(mark)))
    assert.ok(!JSON.stringify(run.factLog.orderedExchanges()).includes(mark))
    const { store } = review.kovo
    assert.ok(!JSON.stringify(store.runDetail(run.runId)).includes(mark))
    assert.ok(!JSON.stringify(run.marks()).includes('evidence'))
  })
})

type Page = Awaited<ReturnType<Awaited<ReturnType<typeof startReview>>['run']['open']>>['page']
