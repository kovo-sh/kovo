import assert from 'node:assert/strict'
import { DatabaseSync } from 'node:sqlite'
import { test } from 'node:test'
import { err, ok } from '../src/server/core/fx/result.ts'
import { own } from '../src/server/interlock/owner.ts'
import { DbContext } from '../src/server/storage/db-context.ts'
import { Ended, lab, Lab, No, On } from './helpers/interlock-lab.ts'

const open = (stored: readonly (readonly [string, string])[] = []) => {
  const client = new DatabaseSync(':memory:'),
    context = new DbContext(client)
  client.exec('CREATE TABLE labs(id TEXT PRIMARY KEY, state TEXT NOT NULL, note TEXT)')
  for (const [id, state] of stored)
    client.prepare('INSERT INTO labs(id, state) VALUES(?, ?)').run(id, state)
  const store = {
    client,
    transaction: <T>(fn: () => T) => context.write(() => fn()),
  }
  const take = () =>
    own(lab, {
      store,
      table: 'labs',
      columns: ['state'],
      save: s => [JSON.stringify(s)] as const,
      load: r => JSON.parse(String(r['state'])) as unknown,
      born: [Lab.Idle({ last: Ended.NeverStarted })],
      deletable: ['Idle'],
      together: () => {},
    })
  return { client, store, take }
}
const start = On.Start()

test('an event gives the next state, or the reason why not, and a refused one changes nothing', () => {
  const labs = open().take()
  assert.deepEqual(labs.send('r', start), ok(Lab.Booting()))
  assert.deepEqual(labs.send('r', start), err(No.Starting))
  assert.equal(labs.read('r').kind, 'Booting')
  labs.send('r', On.Stop())
  assert.deepEqual(labs.send('r', start), err(No.Stopping))
  labs.send('r', On.Removed())
  assert.deepEqual(labs.read('r'), Lab.Idle({ last: Ended.Asked }))
})
test('ownership inside a transaction, or next to another owner, is refused', () => {
  const t = open()
  t.client.exec('BEGIN')
  assert.throws(t.take, /outside a transaction/)
  t.client.exec('ROLLBACK')
  t.take()
  assert.throws(t.take, /already exists/)
})
test('a row that cannot be read stops the whole take-over: nothing moves, and it can be retried', () => {
  const t = open([
    ['good', JSON.stringify(Lab.Booting())],
    ['bad', '{"kind":"Flying"}'],
  ])
  assert.throws(t.take, /Not a known state/)
  assert.match(
    String(t.client.prepare("SELECT state FROM labs WHERE id='good'").get()?.['state']),
    /Booting/,
  )
  t.client.exec("DELETE FROM labs WHERE id='bad'")
  const labs = t.take()
  assert.deepEqual(labs.read('good'), Lab.Stopping({ last: Ended.Restarted }))
})
test('a change that is part of a larger transaction is undone with it', () => {
  const t = open(),
    labs = t.take()
  assert.throws(() =>
    t.store.transaction(() => {
      labs.send('r', start)
      throw new Error('later step failed')
    }),
  )
  assert.equal(labs.read('r').kind, 'Idle')
  t.store.transaction(() => {
    labs.send('r', start)
  })
  assert.equal(labs.read('r').kind, 'Booting')
})
test('a running lab cannot be deleted or overwritten', () => {
  const t = open(),
    labs = t.take()
  labs.send('r', start)
  for (const sql of [
    'DELETE FROM labs',
    "UPDATE labs SET state='x'",
    "UPDATE labs SET id='z'",
    "INSERT OR REPLACE INTO labs(id,state) VALUES('r','x')",
  ])
    assert.throws(() => {
      t.client.exec(sql)
    }, /only the owner/)
})
