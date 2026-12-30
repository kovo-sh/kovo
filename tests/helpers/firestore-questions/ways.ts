/** Groups J to N: the ways in which a page and a server talk to Firestore. */
import type { OpenChannel } from './channel.ts'
import type { Lab, Reply, Who } from './lab.ts'
import type { Fields, Json } from './values.ts'
import { and, order, from, field, toServer, errorOf, sleep } from './values.ts'

/** Opens a listening channel, does something, notes what came after it. */
async function whileListening(
  { listen }: Lab,
  who: Who,
  target: Json,
  change: (channel: OpenChannel) => Promise<unknown>,
  fits: (event: string) => boolean,
  ms = 30_000,
) {
  const channel = await listen(who, target)
  const first = [...channel.events]
  await sleep(300)
  const before = channel.events.length
  await change(channel)
  const start = Date.now()
  const came = await channel.until((event, i) => i >= before && fits(event), ms)
  const secondsUntil = came ? Number(((Date.now() - start) / 1000).toFixed(1)) : null
  await sleep(300)
  await channel.close()
  // `then` is the form of the messages; `shows` is what a page shows after them. The same page can
  // come from other messages.
  return {
    status: channel.opened.status,
    facts: { first, then: channel.events.slice(before), came, shows: channel.shows() },
    varies: { secondsUntil },
  }
}

export async function waysQuestions(lab: Lab, asks: (group: string) => boolean): Promise<void> {
  const {
    q,
    seed,
    get,
    patch,
    remove,
    runQuery,
    batchGet,
    count,
    commit,
    w,
    personOf,
    look,
    asLibrary,
    nameOf,
    plain,
    DB,
    listen,
    listenOnce,
    mayOpen,
    writeThrough,
    oneDocument,
    aQuery,
    grpc,
    messages,
  } = lab
  const ada = personOf('ada').uid
  const bob = personOf('bob').uid

  // J. The listening channel of the browser library. onSnapshot, and also getDoc and getDocs: the
  // library reads everything except transactions and counts through this channel. The numbers 2
  // and 4 are the target ids the page chose.
  if (asks('J')) {
    const note = (id: string, owner: string): Record<string, Fields> => ({
      [`kc_notes/${id}`]: { owner, text: id },
    })
    await seed({
      ...note('j1', ada),
      ...note('j2', ada),
      ...note('j3', bob),
      ...note('j4', ada),
      ...note('j5', ada),
      ...note('j6', ada),
      ...note('j7', ada),
      'kc_open/j': { n: 1 },
      'kc_flags/door': { open: true },
      'kc_flagged/one': { a: 1 },
      'kc_flagged/two': { a: 1 },
      'kc_chats/j': { participants: [ada, bob] },
      'kc_chats/j/messages/m1': { text: 'hi', timestamp: 1 },
    })
    const jNotes = aQuery(
      from('kc_notes', {
        where: and(field('owner', 'EQUAL', ada), field('text', 'IN', ['j1', 'j2', 'changed'])),
      }),
    )
    await q('J01', 'One own document', () => listenOnce('ada', oneDocument('kc_notes/j1')))
    await q('J02', 'A query with the filter the rule needs', () => listenOnce('ada', jNotes))
    await q('J03', "Another user's document", () => listenOnce('bob', oneDocument('kc_notes/j1')))
    await q('J04', 'A query the rule does not allow', () =>
      listenOnce('ada', aQuery(from('kc_notes'))),
    )
    await q('J05', 'Signed out, a document the rule keeps for users', () =>
      listenOnce(null, oneDocument('kc_notes/j1')),
    )
    await q('J06', 'Signed out, an open document', () => listenOnce(null, oneDocument('kc_open/j')))
    await q('J07', 'A document that does not exist', () =>
      listenOnce('ada', oneDocument('kc_open/nothing')),
    )
    await q('J08', 'A document that does not exist, the rule looks at its data', () =>
      listenOnce('ada', oneDocument('kc_notes/nothing')),
    )
    await q('J09', 'A list without results', () =>
      listenOnce(
        'ada',
        aQuery(
          from('kc_notes', {
            where: and(field('owner', 'EQUAL', ada), field('text', 'EQUAL', 'no such text')),
          }),
        ),
      ),
    )
    await q('J10', 'Two targets on one channel, the second is refused', async () => {
      const channel = await listen('ada', oneDocument('kc_notes/j1'))

      await channel.send({
        database: DB,
        addTarget: { ...oneDocument('kc_notes/j3'), targetId: 4 },
      })
      await channel.until(event => event.startsWith('REMOVE 4') || event.startsWith('error'))
      await patch('admin', 'kc_notes/j1', { text: 'later' }, { mask: ['text'] })
      const goesOn = await channel.until(event => event.includes('later'))
      await patch('admin', 'kc_notes/j1', { text: 'j1' }, { mask: ['text'] })
      await channel.close()
      return {
        status: channel.opened.status,
        facts: { second: channel.events.filter(event => / 4\b/.test(event)), goesOn },
      }
    })
    await q('J11', 'The page stops listening to one target', () =>
      whileListening(
        lab,
        'ada',
        oneDocument('kc_notes/j1'),
        channel => channel.send({ database: DB, removeTarget: 2 }),
        event => event.startsWith('REMOVE'),
      ),
    )
    await q('J12', 'Somebody else changes a document of the list', () =>
      whileListening(
        lab,
        'ada',
        jNotes,
        () => patch('admin', 'kc_notes/j2', { text: 'changed' }, { mask: ['text'] }),
        event => event.includes('changed'),
      ).then(res => ({
        ...res,
        facts: {
          ...res.facts,
          onlyTheChanged: !res.facts.then.some(event => event.includes('kc_notes/j1')),
        },
      })),
    )
    await q('J13', 'A document of the list is deleted', () =>
      whileListening(
        lab,
        'ada',
        jNotes,
        () => remove('admin', 'kc_notes/j2'),
        event => /^deleted|^removed|out of|^RESET/.test(event),
      ),
    )
    await q('J14', "A document of the list becomes Bob's, so it no longer fits the filter", () =>
      whileListening(
        lab,
        'ada',
        aQuery(
          from('kc_notes', {
            where: and(field('owner', 'EQUAL', ada), field('text', 'EQUAL', 'j4')),
          }),
        ),
        () => patch('admin', 'kc_notes/j4', { owner: bob }, { mask: ['owner'] }),
        event => /^deleted|^removed|out of|^REMOVE|^RESET/.test(event),
      ),
    )
    await q('J15', "The one document listened to becomes Bob's: the rule no longer allows it", () =>
      whileListening(
        lab,
        'ada',
        oneDocument('kc_notes/j5'),
        () =>
          patch(
            'admin',
            'kc_notes/j5',
            { owner: bob, text: 'secret of bob' },
            { mask: ['owner', 'text'] },
          ),
        event => /REMOVE|secret/.test(event),
      ),
    )
    await q('J16', 'The rule depends on another document, and that one changes to "closed"', () =>
      whileListening(
        lab,
        null,
        oneDocument('kc_flagged/one'),
        () => {
          return patch('admin', 'kc_flags/door', { open: false }, { mask: ['open'] })
        },
        event => event.startsWith('REMOVE'),
        60_000,
      ),
    )
    await q('J17', 'After that the watched document itself changes', async () => {
      await patch('admin', 'kc_flags/door', { open: true }, { mask: ['open'] })
      await sleep(1000)

      return whileListening(
        lab,
        null,
        oneDocument('kc_flagged/two'),
        async () => {
          await patch('admin', 'kc_flags/door', { open: false }, { mask: ['open'] })
          await sleep(2000)
          await patch('admin', 'kc_flagged/two', { a: 'after the door closed' }, { mask: ['a'] })
        },
        event => /REMOVE|after the door/.test(event),
      )
    })
    await q(
      'J18',
      'A page comes back with its mark ("resume token"), one document changed meanwhile',
      async () => {
        const mark = aQuery(
          from('kc_notes', {
            where: and(field('owner', 'EQUAL', ada), field('text', 'IN', ['j6', 'j7', 'j6b'])),
          }),
        )
        const first = await listen('ada', mark)
        await sleep(500)
        await first.close()
        await patch('admin', 'kc_notes/j6', { text: 'j6b' }, { mask: ['text'] })
        const again = await listen('ada', mark, { resumeToken: first.resumeToken })
        await sleep(500)
        await again.close()
        return {
          status: again.opened.status,
          facts: {
            again: again.events,
            onlyTheChanged: !again.events.some(event => event.includes('kc_notes/j7')),
          },
        }
      },
    )
    await q('J19', 'A list below a document, in the order of a field', () =>
      listenOnce(
        'ada',
        aQuery(
          from('messages', { orderBy: [order('timestamp'), order('__name__')] }),
          'kc_chats/j',
        ),
      ),
    )
    await q('J20', 'A query without its index', async () => {
      const res = await listenOnce(
        'ada',
        aQuery(
          from('kc_signed', {
            where: field('a', 'EQUAL', 1),
            orderBy: [order('b', 'DESCENDING'), order('__name__', 'DESCENDING')],
          }),
        ),
      )
      const events: string[] = res.facts.events
      res.facts.words = events.find(event => event.includes('because 9')) ?? null
      res.facts.events = events.map(event => event.replace(/(because 9).*/s, '$1'))
      return res
    })
    await q('J22', 'The token in the address ($httpHeaders), as library 8 sends it', () =>
      listenOnce('ada', oneDocument('kc_notes/j1'), { inAddress: true }),
    )
    await q('J23', 'The same channel by long polling (each answer ends)', async () => {
      const res = await listenOnce('ada', oneDocument('kc_notes/j1'), { polling: true })
      return { ...res, facts: { ...res.facts, severalAnswers: res.answers > 1 } }
    })
    await q('J21', 'Any page address (Origin) may open the channel', async () => {
      const res = await mayOpen()
      await res.text()
      return {
        status: res.status,
        facts: {
          origin: res.headers.get('access-control-allow-origin'),
          credentials: res.headers.get('access-control-allow-credentials'),
        },
      }
    })
  }

  // K. Changes from the browser library. setDoc, addDoc, updateDoc, deleteDoc and writeBatch
  // travel through a second channel, not through REST.
  if (asks('K')) {
    await seed({
      'kc_notes/k1': { owner: ada, text: 'k1' },
      'kc_notes/k2': { owner: ada, text: 'k2' },
      'kc_notes/k3': { owner: bob, text: 'k3' },
      'kc_open/k': { n: 1 },
    })
    await q('K01', 'Ada changes her note', () =>
      writeThrough('ada', [w.update('kc_notes/k1', { text: 'new' })]),
    )
    await q('K02', "Bob changes Ada's note", async () => {
      const res = await writeThrough('bob', [w.update('kc_notes/k1', { text: 'bob' })])
      res.facts.now = (await look('kc_notes/k1'))?.text
      return res
    })
    await q('K03', "A batch: one of Ada's notes and one of Bob's", async () => {
      const res = await writeThrough('ada', [
        w.update('kc_notes/k2', { text: 'batch' }),
        w.update('kc_notes/k3', { text: 'batch' }),
      ])
      res.facts.now = [(await look('kc_notes/k2'))?.text, (await look('kc_notes/k3'))?.text]
      return res
    })
    await q('K04', 'Two changes one after the other on one channel', () =>
      writeThrough(
        'ada',
        [w.update('kc_notes/k1', { text: '1' })],
        [w.update('kc_notes/k1', { text: '2' })],
      ),
    )
    await q('K05', 'updateDoc on a document that does not exist', () =>
      writeThrough('ada', [w.update('kc_open/nothing', { a: 1 })]),
    )
    await q('K06', 'Signed out, a rule that asks for a user', () =>
      writeThrough(null, [w.set('kc_signed/k', { a: 1 })]),
    )
    await q('K07', 'Signed out, an open rule', () =>
      writeThrough(null, [w.set('kc_open/k2', { a: 1 })]),
    )
    await q('K08', 'increment and serverTimestamp in one change', async () => {
      const res = await writeThrough('ada', [
        {
          ...w.update('kc_open/k', {}, []),
          updateTransforms: [toServer.plus('n', 1), toServer.time('at')],
        },
      ])
      const now = await look('kc_open/k')
      Object.assign(res.facts, { n: now?.n, at: typeof now?.at === 'string' })
      return res
    })
  }

  // L. Several changes at once, transactions, and two people writing at the same time. The browser
  // library reads first and then writes "only if unchanged since". The server library holds locks
  // instead.
  if (asks('L')) {
    await seed({
      'kc_notes/l1': { owner: ada, text: '1' },
      'kc_notes/l2': { owner: bob, text: '1' },
      'kc_open/l': { n: 0 },
      'kc_open/lock': { n: 0 },
      'kc_open/lock2': { n: 0 },
      'kc_open/both': { n: 0 },
      'kc_open/last': { n: 0 },
      'kc_open/gone': { n: 0 },
      'kc_open/idle': { n: 0 },
      'kc_open/skew1': { on: true },
      'kc_open/skew2': { on: true },
    })
    const stampOf = async (path: string): Promise<string> =>
      (await get('admin', path)).body.updateTime
    const update = (path: string, data: Fields, updateTime: string): Json => ({
      ...w.merge(path, data),
      currentDocument: { updateTime },
    })
    const open: [Who, string][] = []
    const begun = async (who: Who): Promise<string | undefined> => {
      const { body } = await asLibrary(who, 'beginTransaction', {})
      if (body?.transaction) open.push([who, body.transaction])
      return body?.transaction
    }
    await q('L01', 'A batch with one refused change', async () => {
      const res = await commit('ada', [
        w.update('kc_notes/l1', { text: '2' }),
        w.update('kc_notes/l2', { text: '2' }),
      ])
      return { ...res, facts: { now: (await look('kc_notes/l1'))?.text } }
    })
    await q('L02', 'A batch with a change of a document that does not exist', async () => {
      const res = await commit('ada', [
        w.update('kc_open/l', { n: 5 }),
        w.update('kc_open/nothing', { n: 5 }),
      ])
      return { ...res, facts: { now: (await look('kc_open/l'))?.n } }
    })
    await q('L03', 'Browser transaction: write with the time of the version read', async () => {
      return commit('ada', [update('kc_open/l', { n: 1 }, await stampOf('kc_open/l'))])
    })
    await q('L04', 'The same with the time of an older version', async () => {
      const old = await stampOf('kc_open/l')
      await patch('admin', 'kc_open/l', { n: 7 })
      return commit('ada', [update('kc_open/l', { n: 2 }, old)])
    })
    await q('L05', 'Browser transaction that only looked at a document ("verify")', async () => {
      return commit('ada', [
        w.merge('kc_open/last', { n: 1 }),
        {
          verify: nameOf('kc_open/l'),
          currentDocument: { updateTime: await stampOf('kc_open/l') },
        },
      ])
    })
    await q('L06', '"verify" of a document Ada may not read', async () => {
      return commit('ada', [
        w.merge('kc_open/last', { n: 2 }),
        {
          verify: nameOf('kc_notes/l2'),
          currentDocument: { updateTime: await stampOf('kc_notes/l2') },
        },
      ])
    })
    await q('L07', 'Creating "only if it is not there", it is there', () =>
      commit('ada', [w.set('kc_open/l', { n: 1 }, { currentDocument: { exists: false } })]),
    )
    await q('L08', 'A commit with nothing in it', () => commit('ada', []))
    await q('L09', 'Two changes "+1" at the same moment', async () => {
      const one = () =>
        commit('ada', [
          { ...w.update('kc_open/both', {}, []), updateTransforms: [toServer.plus('n', 1)] },
        ])
      const both = await Promise.all([one(), one()])
      return { facts: { answers: both.map(res => res.status), n: (await look('kc_open/both'))?.n } }
    })
    await q(
      'L10',
      'Two people create the same id at the same moment, "only if it is not there"',
      async () => {
        const one = (who: Who) =>
          commit(who, [w.set('kc_open/race', { by: 'x' }, { currentDocument: { exists: false } })])
        return {
          facts: {
            answers: (await Promise.all([one('ada'), one('bob')])).map(res => res.status).sort(),
          },
        }
      },
    )
    const both = async (who: Who, path: string): Promise<Reply> => {
      // two transactions read the same document, then both write it

      const [one, two] = [await begun(who), await begun(who)]
      if (!one || !two || one === two) return { facts: { opened: false } }
      await batchGet(who, [path], { transaction: one })
      await batchGet(who, [path], { transaction: two })
      const start = Date.now()
      const answers = await Promise.all([
        commit(who, [w.merge(path, { n: 1 })], { transaction: one }),
        commit(who, [w.merge(path, { n: 2 })], { transaction: two }),
      ])
      // Who wins, and whether anybody does, changes from run to run: noted, but not compared.
      return {
        facts: {
          bothWent: answers.every(res => res.status === 200),
          losersGet: [...new Set(answers.flatMap(res => errorOf(res.body)?.status ?? []))],
        },
        varies: {
          answers: answers.map(res => res.status).sort(),
          words: answers.map(res => errorOf(res.body)?.message).filter(Boolean),
          tookLongerThan5s: Date.now() - start > 5000,
        },
      }
    }
    await q('L11', 'Server library: two transactions read the same document, then both write', () =>
      both('admin', 'kc_open/lock'),
    )
    await q('L12', 'The same as a signed-in user by REST', () => both('ada', 'kc_open/lock2'))
    const held = async (ms: number) => {
      const one = await begun('admin')
      await batchGet('admin', ['kc_open/idle'], { transaction: one })
      const start = Date.now()
      const outside = commit('ada', [w.merge('kc_open/idle', { by: 'outside' })]).then(res => ({
        answer: `${res.status} ${errorOf(res.body)?.status ?? 'ok'}`,
        waited: Date.now() - start > 700,
      }))
      await sleep(ms)
      const inside = await commit('admin', [w.merge('kc_open/idle', { n: 1 })], {
        transaction: one,
      })
      return {
        facts: {
          outside: await outside,
          inside: `${inside.status} ${errorOf(inside.body)?.status ?? 'ok'}`,
        },
      }
    }
    await q(
      'L13',
      'A plain change by somebody else while a transaction of the server library holds the document for 1 second',
      () => held(1000),
    )
    await q('L18', 'The same, the transaction holds it for 8 seconds', () => held(8000))
    await q(
      'L14',
      'Two transactions, each reads both documents and changes another one',
      async () => {
        const [one, two] = [await begun('admin'), await begun('admin')]
        for (const transaction of [one, two])
          await batchGet('admin', ['kc_open/skew1', 'kc_open/skew2'], { transaction })
        const answers = await Promise.all([
          commit('admin', [w.merge('kc_open/skew1', { on: false })], { transaction: one }),
          commit('admin', [w.merge('kc_open/skew2', { on: false })], { transaction: two }),
        ])
        return {
          facts: { bothWent: answers.every(res => res.status === 200) },
          varies: {
            answers: answers
              .map(res => `${res.status} ${errorOf(res.body)?.status ?? 'ok'}`)
              .sort(),
          },
        }
      },
    )
    await q('L15', 'Commit with a made-up transaction', () =>
      commit('admin', [w.merge('kc_open/gone', { n: 1 })], {
        transaction: Buffer.from('kovo-check').toString('base64'),
      }),
    )
    await q('L16', 'Commit after the transaction was given up (rollback)', async () => {
      const one = await begun('admin')
      await plain('admin', 'POST', ':rollback', { transaction: one })
      return commit('admin', [w.merge('kc_open/gone', { n: 1 })], { transaction: one })
    })
    await q(
      'L17',
      'A signed-in user starts a transaction and reads a foreign document in it',
      async () => {
        const transaction = await begun('ada')
        return {
          ...(await batchGet('ada', ['kc_notes/l2'], { transaction })),
          facts: { opened: Boolean(transaction) },
        }
      },
    )
    await q(
      'L19',
      'A signed-in user starts a transaction by REST: is one given at all?',
      async () => {
        const res = await asLibrary('ada', 'beginTransaction', {})
        if (res.body?.transaction) open.push(['ada', res.body.transaction])
        return res
      },
    )
    const between = async (who: Who) => {
      // read in a transaction, somebody else changes the document and is done, then the
      // transaction writes

      await patch('admin', 'kc_open/idle', { n: 0 })
      const one = await begun(who)
      await batchGet(who, ['kc_open/idle'], { transaction: one })
      const outside = await Promise.race([
        patch('admin', 'kc_open/idle', { n: 10 }).then(res => res.status),
        sleep(3000).then(() => 'waits'),
      ])
      const inside = await commit(who, [w.merge('kc_open/idle', { n: 1 })], { transaction: one })
      await sleep(1500)
      return {
        facts: {
          opened: Boolean(one),
          outside,
          inside: `${inside.status} ${errorOf(inside.body)?.status ?? 'ok'}`,
        },
      }
    }
    await q(
      'L20',
      "A user's transaction by REST: somebody else changes the document between its reading and its writing",
      () => between('ada'),
    )
    await q('L21', 'The same with a transaction of the server library', () => between('admin'))
    for (const [who, transaction] of open) await plain(who, 'POST', ':rollback', { transaction }) // no lock may stay behind
  }

  // M. Counting, as `getCountFromServer` does it.
  if (asks('M')) {
    await seed({
      'kc_notes/m1': { owner: ada, text: 'm' },
      'kc_notes/m2': { owner: ada, text: 'm' },
      'kc_getonly/m': { a: 1 },
      'kc_entries/m1': { createdBy: ada, text: 'm', images: null },
    })
    const mine = and(field('owner', 'EQUAL', ada), field('text', 'EQUAL', 'm'))
    await q('M01', 'Ada counts her notes, with the filter', () =>
      count('ada', from('kc_notes', { where: mine })),
    )
    await q('M02', 'Ada counts all notes', () => count('ada', from('kc_notes')))
    await q('M03', 'Signed out, a rule that asks for a user', () => count(null, from('kc_entries')))
    await q('M04', 'Counting where only "get" is allowed', () => count('ada', from('kc_getonly')))
    await q('M05', 'Counting an empty result', () =>
      count('ada', from('kc_signed', { where: field('a', 'EQUAL', 'nothing') })),
    )
    await q('M06', 'Counting with a filter and an order that need an index', () =>
      count(
        'mia',
        from('kc_entries', {
          where: field('createdBy', 'EQUAL', ada),
          orderBy: [order('text', 'DESCENDING')],
        }),
      ),
    )
  }

  // N. The server library with a service account. Rules do not count here. By REST and in the
  // library's own form (gRPC). grpcStatus: 0 fine, 5 not found, 7 refused, 9 index missing, 16 bad
  // token.
  if (asks('N')) {
    await seed({
      'kc_elsewhere/n1': { a: 1 },
      'kc_elsewhere/n2': { a: 2 },
      'kc_elsewhere/n1/kc_items/i': { owner: ada },
      'kc_notes/n1': { owner: ada, text: 'n' },
    })
    await q('N01', 'A document no rule allows', () => get('admin', 'kc_elsewhere/n1'))
    await q('N02', 'A whole collection no rule allows', () =>
      runQuery('admin', from('kc_elsewhere', { where: field('a', 'IN', [1, 2]), limit: 2 })).then(
        res => ({
          ...res,
          facts: res.facts && { got: res.facts.got.filter(path => /n[12]$/.test(path)) },
        }),
      ),
    )
    await q('N03', 'A change where the rule says no', () =>
      commit('admin', [w.set('kc_elsewhere/n3', { a: 3 })]),
    )
    await q('N04', 'getAll with a document that does not exist', () =>
      batchGet('admin', ['kc_elsewhere/n1', 'kc_elsewhere/nothing']),
    )
    await q('N05', 'The names of the collections below a document', async () => {
      const res = await plain('admin', 'POST', '/kc_elsewhere/n1:listCollectionIds', {})
      return { ...res, fields: false, facts: { ids: res.body?.collectionIds ?? null } }
    })
    await q('N06', 'The names of the collections, asked by a signed-in user', async () => {
      const res = await plain('ada', 'POST', ':listCollectionIds', {})
      return { ...res, fields: false, facts: { ids: res.body?.collectionIds?.length ?? null } }
    })
    await q('N07', 'The same by an ADMIN (a rule over everything)', async () => {
      const res = await plain('mia', 'POST', ':listCollectionIds', {})
      return { ...res, fields: false, facts: { some: Boolean(res.body?.collectionIds?.length) } }
    })
    await q('N08', 'Library form: one document, as the service account', () =>
      grpc(messages.get('kc_elsewhere/n1'), 'admin'),
    )
    await q('N09', 'Library form: a document that does not exist', () =>
      grpc(messages.get('kc_elsewhere/nothing'), 'admin'),
    )
    await q('N10', 'Library form: doc.get() of the library (BatchGetDocuments)', () =>
      grpc(messages.batchGet(['kc_elsewhere/n1', 'kc_elsewhere/nothing']), 'admin'),
    )
    await q('N11', 'Library form: a collection', async () => {
      const res = await grpc(messages.all('kc_banned'), 'admin')
      return { ...res, facts: { grpcStatus: res.facts.grpcStatus } }
    })
    await q('N12', 'Library form: a change', () =>
      grpc(messages.set('kc_elsewhere/n4', 'text', 'x'), 'admin'),
    )
    await q('N13', 'Library form without a token, a document kept for its owner', () =>
      grpc(messages.get('kc_notes/n1'), null),
    )
    await q('N14', "Library form with Ada's token: her note and nobody else's", async () => ({
      facts: {
        ada: (await grpc(messages.get('kc_notes/n1'), 'ada')).facts.grpcStatus,
        bob: (await grpc(messages.get('kc_notes/n1'), 'bob')).facts.grpcStatus,
      },
    }))
    await q('N15', 'Library form with a word as token', () =>
      grpc(messages.get('kc_notes/n1'), 'kovo-check'),
    )
  }
}
