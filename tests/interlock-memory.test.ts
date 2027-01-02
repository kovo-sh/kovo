import assert from 'node:assert/strict'
import { test } from 'node:test'
import { err, ok, type Result } from '../src/server/core/fx/result.ts'
import {
  type AnyOf,
  cause,
  events,
  failures,
  ignore,
  jobOf,
  live,
  liveMachine,
  nothing,
  states,
} from '../src/server/interlock/machine.ts'
import { keep, keepOne } from '../src/server/interlock/memory.ts'

interface Tag {
  readonly tag: string
}
const Failure = failures('test.interlock-memory.Failure', { Refused: { error: cause } })
const Door = states('test.interlock-memory.Door', {
  Shut: {},
  Opening: { by: live<Tag>('tag') },
  Open: {},
  Closing: {},
  Jammed: {},
})
type Door = AnyOf<typeof Door>
const On = events('test.interlock-memory.On', { Open: { by: live<Tag>('tag') }, Close: {} })
const No = { Opening: 'The door is already opening.' } as const

type End = Result<void, ReturnType<typeof Failure.Refused>>
interface Tools {
  readonly move: (way: string, stop: AbortSignal) => Promise<End>
}
type In<K extends Door['kind']> = Extract<Door, { kind: K }>
const door = liveMachine<typeof Door, typeof On, (typeof No)[keyof typeof No], Tools>(Door, On, {
  Shut: { work: nothing, on: { Open: (_, e) => Door.Opening(e), Close: ignore } },
  Jammed: { work: nothing, on: { Open: (_, e) => Door.Opening(e), Close: ignore } },
  Open: { work: nothing, on: { Open: ignore, Close: () => Door.Closing() } },
  Opening: {
    work: jobOf<In<'Opening'>, Door, Tools>()({
      run: (_, { by }, tools, stop) => tools.move(`open by ${by.tag}`, stop),
      done: () => Door.Open(),
      failed: () => Door.Shut(),
      crashed: () => Door.Jammed(),
    }),
    // Another hand may take over while it opens: the same kind, so the same work.
    on: {
      Open: (s, { by }) => (by.tag === s.by.tag ? No.Opening : Door.Opening({ by })),
      Close: () => Door.Closing(),
    },
  },
  Closing: {
    work: jobOf<In<'Closing'>, Door, Tools>()({
      run: (_, __, tools, stop) => tools.move('close', stop),
      done: () => Door.Shut(),
      failed: () => Door.Jammed(),
      crashed: () => Door.Jammed(),
    }),
    on: { Open: ignore, Close: ignore },
  },
})

/** A door whose every move waits for the test. */
const open = (together: (from: Door, to: Door) => void = () => {}) => {
  const moves: { way: string; stop: AbortSignal; end: PromiseWithResolvers<End> }[] = []
  const bugs: unknown[] = []
  const doors = keep(door, {
    born: Door.Shut(),
    together: (_, from, to) => {
      together(from, to)
    },
    tools: {
      move: (way, stop) => {
        const end = Promise.withResolvers<End>()
        moves.push({ way, stop, end })
        return end.promise
      },
    },
    crashed: (_, error) => void bugs.push(error),
  })
  return { doors, moves, bugs }
}
const ann = { tag: 'ann' }
const turn = () => new Promise<void>(done => void setImmediate(done))
const kindIs = (kind: Door['kind']) => (s: Door) => s.kind === kind

test('a state starts its work, and the outcome of the work gives the next state', async () => {
  const { doors, moves } = open()
  assert.deepEqual(doors.send('a', On.Open({ by: ann })), ok(Door.Opening({ by: ann })))
  assert.deepEqual(doors.send('a', On.Open({ by: ann })), err(No.Opening))
  await turn()
  assert.deepEqual(
    moves.map(m => m.way),
    ['open by ann'],
  )
  moves[0]?.end.resolve(ok(undefined))
  assert.deepEqual(await doors.until('a', kindIs('Open')), Door.Open())
})
test('a state of the same kind keeps its work', async () => {
  const { doors, moves } = open()
  doors.send('a', On.Open({ by: ann }))
  await turn()
  doors.send('a', On.Open({ by: { tag: 'bob' } }))
  await turn()
  assert.equal(moves.length, 1)
  assert.equal(moves[0]?.stop.aborted, false)
})
test('the next work starts only when the old work has ended, and a late outcome changes nothing', async () => {
  const { doors, moves } = open()
  doors.send('a', On.Open({ by: ann }))
  await turn()
  doors.send('a', On.Close())
  await turn()
  assert.equal(moves[0]?.stop.aborted, true)
  assert.equal(moves.length, 1, 'the old work still runs')
  moves[0]?.end.resolve(ok(undefined))
  await turn()
  assert.equal(doors.read('a').kind, 'Closing')
  assert.equal(moves[1]?.way, 'close')
})
test('work of a state that has passed already never starts', async () => {
  const { doors, moves } = open()
  doors.send('a', On.Open({ by: ann }))
  doors.send('a', On.Close())
  await turn()
  assert.deepEqual(
    moves.map(m => m.way),
    ['close'],
  )
})
test('an expected failure and a bug each have their own next state, and only the bug is reported', async () => {
  const { doors, moves, bugs } = open()
  doors.send('a', On.Open({ by: ann }))
  doors.send('b', On.Open({ by: ann }))
  await turn()
  const bug = new Error('a bug')
  moves[0]?.end.resolve(err(Failure.Refused({ error: 'locked' })))
  moves[1]?.end.reject(bug)
  await turn()
  assert.deepEqual([doors.read('a').kind, doors.read('b').kind], ['Shut', 'Jammed'])
  assert.deepEqual(bugs, [bug])
  assert.deepEqual(doors.known(), ['b'], 'an id back in its first state is forgotten')
})
test('what must change with a state can refuse it: an event throws, an outcome counts as a bug', async () => {
  const { doors, moves, bugs } = open((_, to) => {
    if (to.kind === 'Open' || to.kind === 'Closing') throw new Error(`no ${to.kind}`)
  })
  doors.send('a', On.Open({ by: ann }))
  assert.throws(() => doors.send('a', On.Close()), /no Closing/)
  assert.equal(doors.read('a').kind, 'Opening')
  await turn()
  assert.equal(moves[0]?.stop.aborted, false)
  moves[0]?.end.resolve(ok(undefined))
  assert.equal((await doors.until('a', kindIs('Jammed'))).kind, 'Jammed')
  assert.match(String(bugs), /no Open/)
})

test('one state is read and changed without an id, and a refusal leaves it as it is', () => {
  const Light = states('test.interlock-memory.Light', { Off: {}, On: {} })
  const Press = events('test.interlock-memory.Press', { Up: {}, Down: {} })
  const one = keepOne(
    liveMachine<typeof Light, typeof Press, 'It is on.', object>(Light, Press, {
      Off: { work: nothing, on: { Up: () => Light.On(), Down: ignore } },
      On: { work: nothing, on: { Up: 'It is on.', Down: () => Light.Off() } },
    }),
    Light.Off(),
  )
  assert.equal(one.read().kind, 'Off')
  assert.deepEqual(one.send(Press.Up()), ok(one.read()))
  assert.deepEqual(one.send(Press.Up()), err('It is on.'))
  assert.equal(one.read().kind, 'On')
  one.send(Press.Down())
  assert.equal(one.read().kind, 'Off')
})
