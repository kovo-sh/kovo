/**
 * What the pages of a scan may ask of the lab's Firestore (`lab-firestore-service.ts`), without a browser: the production route,
 * against the real sign-in service and Kovo's real Firestore server, in front of a stand-in for Google's emulator. Ada's pages read
 * and listen as Ada, a visitor's as a visitor, and no page changes anything. Whatever is refused is counted where it would have
 * arrived. In a real browser: `tests/ui/firestore-scan-pages.test.ts`. Pages of a sign-in: `tests/firestore-sign-in-rules.test.ts`.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { ScanBrowser } from '../src/server/boundary/egress/lab-firebase-service.ts'
import { ADA, BOB } from './helpers/firebase-sign-in-lab.ts'
import {
  type Asked,
  bearer,
  channel,
  DOCUMENTS,
  get,
  HOST,
  idIn,
  line,
  listens,
  NOTE,
  opens,
  ORIGIN,
  post,
  startLab,
  waits,
} from './helpers/firestore-asks.ts'
import { scanBrowser } from './helpers/scan-browser.ts'

const PASSWORDS = [ADA.password, BOB.password]
/** The pages of the app in a scan, as the account that came with `own`. */
const pagesOf = (own: readonly string[], told: string[] = []): ScanBrowser =>
  scanBrowser(() => PASSWORDS, {
    isOwn: text => own.includes(text),
    isApp: origin => origin === ORIGIN.origin,
    onHeldBack: reason => void told.push(reason),
  })

/** The lab with a token of each account, as they came with their saved sessions. */
async function startScan(t: Parameters<typeof startLab>[0]) {
  const lab = await startLab(t)
  const tokenOf = async ({ email, password }: { email: string; password: string }) =>
    (await lab.rig.signIn(email, password)).body.idToken as string
  const [ada, bob] = [await tokenOf(ADA), await tokenOf(BOB)]
  const pages = (own: readonly string[], told?: string[]) =>
    lab.browser(pagesOf(own, told), [...PASSWORDS, ada, bob])
  return { ...lab, ada, bob, pages }
}

describe("the pages of a scan at the lab's Firestore", () => {
  test('read and listen as the account they belong to, and without one as a visitor', async t => {
    const { ada, pages, firestore, put } = await startScan(t)
    const { log } = firestore
    const query = { structuredQuery: { from: [{ collectionId: 'kc_open' }] } }
    const reads = (token: string | null): Asked[] => {
      const headers = token === null ? {} : bearer(token)
      return [
        get(`${HOST}/v1/${NOTE}`, headers),
        get(`${DOCUMENTS}/kc_open?pageSize=5`, headers),
        post(`${DOCUMENTS}:runQuery`, query, headers),
        post(`${DOCUMENTS}:batchGet`, { documents: [NOTE] }, headers),
        opens({ inForm: token === null ? [] : [line(token)] }),
        opens({ inAddress: token === null ? [] : [line(token)] }),
      ]
    }
    for (const [own, token, who] of [
      [[ada], ada, 'user'],
      [[ada], null, 'visitor'],
      [[], null, 'visitor'],
    ] as const)
      for (const asked of reads(token)) {
        log.length = 0
        const { code, text } = await pages(own).send(asked)
        assert.equal(code, 'answered', text)
        assert.equal(/who=(\w+)/.exec(log.join())?.[1], who, asked.url)
      }

    const { send, listening } = pages([ada])
    const id = idIn((await send(opens({ inForm: [line(ada)] }))).text)
    const waiting = async (does: () => Promise<unknown>) => {
      const answer = send(waits(id, seen))
      await does()
      return (await answer).text
    }
    let seen = 0
    const { url } = waits(id)
    // The first answer passed the host and is on its way to the page: only the next wait has nothing to bring.
    const first = await waiting(async () => assert.ok(!listening.onlyListens('GET', url)))
    assert.match(first, /Ada L\./)
    assert.ok(!listening.onlyListens('GET', url))
    seen = Math.max(...[...first.matchAll(/\[(\d+),\[/g)].map(([, number]) => Number(number)))
    const next = await waiting(async () => {
      while (!listening.onlyListens('GET', url)) await new Promise(done => setTimeout(done, 5))
      await put('kc_notes/ada', { owner: { stringValue: 'ada' }, t: { stringValue: 'Ada King' } })
    })
    assert.match(next, /Ada King/)
    assert.ok(!listening.onlyListens('GET', url))
    assert.equal((await send(post(channel(id, { RID: '3', TYPE: 'terminate' }), ''))).status, 200)
  })

  test('nothing else arrives there, and each change is told', async t => {
    const { ada, bob, pages, arrived } = await startScan(t)
    const told: string[] = []
    const { send } = pages([ada], told)
    const id = idIn((await send(opens({ inForm: [line(ada)] }))).text)
    const elsewhere = idIn((await pages([ada]).send(opens({}))).text)
    const NOT_ITS_OWN = /^the token in it was not an ID token of the account whose page this is$/
    const MORE = /^it had more than one token/
    const OUTSIDE = /^it had a (?:password or a )?token outside the one place/
    const OTHER = /^Kovo lets a page only read and listen in Firestore during a scan, and this was /
    const OTHER_SITE = /^the page was not the app's/
    const change = (what: string) =>
      new RegExp(
        `^Kovo does not let a page change data in Firestore during a scan yet \\(${what}\\): a button that saves something does ` +
          'nothing here, and that is no fault of the app$',
      )
    const writes = { writes: [{ update: { name: NOTE, fields: {} } }] }
    const password = ADA.password
    const filter = listens({ labels: { a: password } })
    const says = (said: string) =>
      post(
        channel(id, { RID: '2' }),
        String(new URLSearchParams({ count: '1', ofs: '1', req0___data__: said })),
      )
    const fields = { fields: {} }
    const changes: [string, Asked][] = [
      ['commit', post(`${DOCUMENTS}:commit`, writes, bearer(ada))],
      ['commit', post(`${DOCUMENTS}:commit`, { writes: [{ delete: NOTE }] }, bearer(ada))],
      ['commit', post(`${DOCUMENTS}:commit`, writes)],
      ['batchWrite', post(`${DOCUMENTS}:batchWrite`, writes, bearer(ada))],
      ['beginTransaction', post(`${DOCUMENTS}:beginTransaction`, {}, bearer(ada))],
      ['createDocument', post(`${DOCUMENTS}/kc_open`, fields, bearer(ada))],
      ['patch', { ...post(`${HOST}/v1/${NOTE}`, fields, bearer(ada)), method: 'PATCH' }],
      ['delete', { ...get(`${HOST}/v1/${NOTE}`, bearer(ada)), method: 'DELETE' }],
      [
        'Write',
        { ...opens({ inForm: [line(ada)] }), url: opens({}).url.replace('Listen', 'Write') },
      ],
      [
        'writes in the channel Listen',
        opens({ inForm: [line(ada)], message: listens({ writes: [] }) }),
      ],
      ['writes in the channel Listen', says(JSON.stringify(writes))],
    ]
    const refuses: (readonly [string, RegExp, readonly Asked[]])[] = [
      ...changes.map(([what, asked]) => [what, change(what), [asked]] as const),
      ...[bob, `${ada}x`, 'made-up'].map(
        other =>
          [
            "Bob's token in Ada's page",
            NOT_ITS_OWN,
            [
              opens({ inForm: [line(other)] }),
              opens({ inAddress: [line(other)] }),
              get(`${HOST}/v1/${NOTE}`, bearer(other)),
              post(`${DOCUMENTS}:batchGet`, { documents: [NOTE] }, bearer(other)),
            ],
          ] as const,
      ),
      [
        'beside her own',
        MORE,
        [
          opens({ inForm: [line(ada) + line(bob)] }),
          opens({ inForm: [line(ada)], inAddress: [line(bob)] }),
          opens({ inForm: [line(ada)], headers: bearer(bob) }),
        ],
      ],
      [
        'a token or a password elsewhere',
        OUTSIDE,
        [
          opens({ headers: bearer(bob) }),
          opens({ inForm: [line(ada)], query: { access_token: bob } }),
          get(`${HOST}/v1/${NOTE}?$oauth_token=${bob}`),
          opens({ message: listens({ labels: { a: bob } }) }),
          { ...waits(id), headers: bearer(bob) },
          opens({ message: filter }),
          says(filter),
          get(`${DOCUMENTS}/kc_open/${password}`),
          get(`${DOCUMENTS}/kc_open/${BOB.password}`),
        ],
      ],
      [
        'the channel of another page',
        /^it named a channel that this browser had not opened$/,
        [waits(elsewhere), get(waits(id).url.replace('Listen', 'Write'))],
      ],
      [
        'another call',
        OTHER,
        [
          post(`${DOCUMENTS}:batchGet`, { documents: [NOTE], newTransaction: {} }, bearer(ada)),
          opens({ message: '[]' }),
          get(`${HOST}/`),
        ],
      ],
      [
        'a page of another site',
        OTHER_SITE,
        ['null', 'https://other.example', `${ORIGIN.origin}.other.example`, ''].flatMap(origin =>
          [
            opens({ inForm: [line(ada)] }),
            waits(id),
            get(`${HOST}/v1/${NOTE}`, bearer(ada)),
            get(`${DOCUMENTS}/kc_open`),
            post(`${DOCUMENTS}:commit`, writes, bearer(ada)),
          ].map(one => ({ ...one, headers: { ...one.headers, origin } })),
        ),
      ],
    ]
    const before = arrived.length
    let count = 0
    for (const [what, reason, all] of refuses)
      for (const asked of all) {
        const { status, code, text } = await send(asked)
        assert.deepEqual([status, code], [0, 'sign_in_service_refused'], `${what}: ${text}`)
        assert.match(text, reason, what)
        assert.ok(![...PASSWORDS, 'eyJ', 'made-up', 'kc_'].some(one => text.includes(one)), what)
        count += 1
      }
    assert.equal(arrived.length, before)
    assert.equal(told.length, changes.length, 'a change of another site is none of the app')
    for (const [i, [what]] of changes.entries()) assert.match(told[i] ?? '', change(what))
    t.diagnostic(`${count} requests refused`)

    // Without an account there is no token that a page may come with.
    const visitor = pages([])
    assert.match((await visitor.send(get(`${HOST}/v1/${NOTE}`, bearer(ada)))).text, NOT_ITS_OWN)
    assert.equal(arrived.length, before)
    // Nothing of that took anything away.
    assert.equal((await send(get(`${HOST}/v1/${NOTE}`, bearer(ada)))).status, 200)
    assert.equal((await send(waits(id))).status, 200)
  })
})
