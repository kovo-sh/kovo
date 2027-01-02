// @linux-only: the stand-in computers run Kovo's real host code, which reads /proc
/**
 * Whatever was cut off, cannot be read or is another one now: each command says one thing of one lab, and that is so
 * (`helpers/lab-states.mjs`). More drawn orders: `DRAW_STATES=1-300 node --test tests/labs-in-any-state.test.mjs`.
 */
import test from 'node:test'
import { drawStates, FILES, KILLS } from './helpers/lab-states.mjs'

const isRoot = process.platform === 'win32' || process.getuid() === 0

for (const kill of KILLS)
  test(`a restore that is killed ${kill}: every command says one thing of the lab, and the next kovo up brings it back`, t =>
    drawStates(t, { seed: 1, steps: [{ kill }, { kill, restarts: true }] }))

test('each file of a lab that this user may not read keeps that lab off, and every command names it', async t => {
  if (isRoot) return t.skip('root reads everything')
  await drawStates(t, { seed: 2, steps: FILES.map(unread => ({ unread })) })
})

test('a folder that is another one now keeps its lab off, and every command says so', t =>
  drawStates(t, { seed: 3, steps: [{ replace: true }] }))

test('after any order of killed restores, files that cannot be read, other folders and commands, what each command says of a lab is so', async t => {
  const [from, to = from] = (process.env.DRAW_STATES ?? '1-6').split('-').map(Number)
  for (let seed = from; seed <= to; seed++) t.diagnostic(await drawStates(t, { seed, isRoot }))
})
