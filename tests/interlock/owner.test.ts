import assert from 'node:assert/strict'
import { DatabaseSync } from 'node:sqlite'
import { test } from 'node:test'
import { setTimeout as sleep } from 'node:timers/promises'
import { ok } from '../../src/server/core/fx/result.ts'
import { own } from '../../src/server/interlock/owner.ts'
import { DbContext } from '../../src/server/storage/db-context.ts'
import { type Docker, Ended, lab, Lab, On } from './lab.ts'

const open = (
  docker: Partial<Docker> = {},
  stored: readonly (readonly [string, string])[] = [],
  log: string[] = [],
) => {
  const client = new DatabaseSync(':memory:'),
    context = new DbContext(client)
  client.exec('CREATE TABLE labs(id TEXT PRIMARY KEY, state TEXT NOT NULL, note TEXT)')
  for (const [id, state] of stored)
    client.prepare('INSERT INTO labs(id, state) VALUES(?, ?)').run(id, state)
  const store = {
    client,
    transaction: <T>(fn: () => T) => context.write(() => fn()),
    afterCommit: (fn: () => void) => {
      context.afterCommit(fn)
    },
  }
  const tools: Docker = {
    boot: async g => {
      log.push(`boot ${g}`)
      await sleep(5)
      return ok(undefined)
    },
    remove: async g => {
      log.push(`remove ${g}`)
      await sleep(2)
      return ok(undefined)
    },
    ...docker,
  }
  const bugs: string[] = []
  const take = () =>
    own(lab, {
      store,
      table: 'labs',
      columns: ['state'],
      save: s => [JSON.stringify(s)] as const,
      load: r => JSON.parse(String(r['state'])) as unknown,
      born: Lab.Idle({ last: Ended.NeverStarted }),
      deletable: ['Idle'],
      together: () => {},
      tools,
      failed: (_, f) => {
        log.push(`failed ${f.kind}`)
      },
      crashed: (_, e) => {
        bugs.push(String(e))
      },
    })
  return { client, store, take, log, bugs }
}
const start = On.Start({ generation: 'a' })

test('a stop that reacts to the end of the start is not undone', async () => {
  const log: string[] = []
  let stop = () => {}
  const t = open(
    {
      boot: async (_, signal) => {
        signal.addEventListener('abort', () => {
          log.push('aborted')
        })
        queueMicrotask(stop)
        return ok(undefined)
      },
    },
    [],
    log,
  )
  const labs = t.take()
  stop = () => {
    labs.send('r', On.Stop())
  }
  labs.send('r', start)
  await sleep(20)
  assert.equal(labs.read('r').kind, 'Idle')
  assert.ok(log.includes('remove a'))
})
test('a start left running by its own work still ends before the cleanup', async () => {
  const log: string[] = []
  const t = open(
      {
        boot: async g => {
          await sleep(15)
          log.push(`up ${g}`)
          return ok(undefined)
        },
      },
      [],
      log,
    ),
    labs = t.take()
  labs.send('r', start)
  await sleep(3)
  labs.send('r', On.Stop())
  await sleep(40)
  assert.deepEqual(log, ['up a', 'remove a'])
  assert.equal(labs.read('r').kind, 'Idle')
})
test('an outcome that cannot be stored once does not leave the lab stuck', async () => {
  const t = open()
  let broken = false
  const real = t.store.transaction
  t.store.transaction = fn => {
    if (broken) {
      broken = false
      throw new Error('disk')
    }
    return real(fn)
  }
  const labs = t.take()
  labs.send('r', start)
  broken = true
  await sleep(30)
  assert.equal(labs.read('r').kind, 'Idle')
  assert.equal(t.bugs.length, 1)
})
test('ownership inside a transaction, or next to another owner, is refused', () => {
  const t = open()
  t.client.exec('BEGIN')
  assert.throws(t.take, /outside a transaction/)
  t.client.exec('ROLLBACK')
  t.take()
  assert.throws(t.take, /already exists/)
})
test('a row that cannot be read stops the whole take-over: nothing moves, nothing runs, and it can be retried', async () => {
  const t = open({}, [
    ['good', JSON.stringify(Lab.Booting({ generation: 'a' }))],
    ['bad', '{"kind":"Flying"}'],
  ])
  assert.throws(t.take, /Not a known state/)
  await sleep(10)
  assert.deepEqual(t.log, [])
  assert.match(
    String(t.client.prepare("SELECT state FROM labs WHERE id='good'").get()?.['state']),
    /Booting/,
  )
  t.client.exec("DELETE FROM labs WHERE id='bad'")
  const labs = t.take()
  await sleep(15)
  assert.equal(labs.read('good').kind, 'Idle')
})
test('a change that is part of a larger transaction starts its work only when that commits', async () => {
  const t = open(),
    labs = t.take()
  assert.throws(() =>
    t.store.transaction(() => {
      labs.send('r', start)
      throw new Error('later step failed')
    }),
  )
  await sleep(10)
  assert.deepEqual(t.log, [])
  assert.equal(labs.read('r').kind, 'Idle')
  t.store.transaction(() => {
    labs.send('r', start)
    assert.deepEqual(t.log, [])
  })
  await sleep(15)
  assert.equal(labs.read('r').kind, 'Active')
})
test('a running lab cannot be deleted or overwritten', async () => {
  const t = open(),
    labs = t.take()
  labs.send('r', start)
  await sleep(15)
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
