// Review proofs for d1ea6f1ba690: real `kovo setup` and `kovo uninstall` on the hermetic harness. Every key is made up.
import assert from 'node:assert/strict'
import test from 'node:test'
import { withModelServer } from './helpers/cli-model-server.ts'

const SECOND = 'made-up-model-key-0123456789-second'
const THIRD = 'made-up-model-key-0123456789-third'
const runner = async () => ({ code: 1, stdout: '', stderr: '' })
const uninstall = h => h.cli(['uninstall', '--json'], { runner })
const names = h => h.on().map(({ name }) => name)

/** Setup is done with Fireworks, the user has added a model of their own, and a plain uninstall has kept the data. */
async function fireworksKept(t) {
  const h = await withModelServer(t, ['--model-provider', 'fireworks'])
  const gateway = { name: 'Mine', endpoint: 'https://gateway.example.com/v1', key: THIRD }
  const mine = await h.add(h.own, gateway)
  assert.equal((await uninstall(h)).envelope.status, 'ok')
  return { ...h, mine, isOn: id => h.on().some(model => model.id === id) }
}
const show = (t, label, out) =>
  t.diagnostic(`${label}: ${out.envelope.status} ${out.data.message ?? out.stdout}`)

test('open step: a no, then a yes to the key in the environment, leaves the model the user added on', async t => {
  const h = await fireworksKept(t)
  const given = { env: { FIREWORKS_API_KEY: SECOND } }
  show(t, 'no', await h.run(['--found-key', 'no'], given))
  show(t, 'yes', await h.run(['--found-key', 'yes'], given))
  t.diagnostic(names(h).join(', '))
  assert.ok(!h.isOn(h.own), 'the refused one is off')
  assert.ok(h.isOn(h.mine), 'the one of the user stays on')
})

test('open step: a no, a yes with no key there, then a typed key leaves the model the user added on', async t => {
  const h = await fireworksKept(t)
  show(t, 'no', await h.run(['--found-key', 'no']))
  show(t, 'yes', await h.run(['--found-key', 'yes']))
  show(t, 'key', await h.pipe(SECOND))
  assert.ok(!h.isOn(h.own), 'the refused one is off')
  assert.ok(h.isOn(h.mine), 'the one of the user stays on')
})

test('open step after a no and an uninstall: a yes does not keep the refused model on beside the new one', async t => {
  const h = await fireworksKept(t)
  await h.run([])
  await h.run(['--found-key', 'no'])
  await uninstall(h)
  show(t, 'plain', await h.run([]))
  show(t, 'yes', await h.run(['--found-key', 'yes']))
  show(t, 'key', await h.pipe(SECOND))
  t.diagnostic(names(h).join(', '))
  assert.ok(!h.isOn(h.own), 'the refused one is off')
})

test('a yes takes back a no to a kept key that setup had not taken yet', async t => {
  const h = await fireworksKept(t)
  await h.run(['--found-key', 'no'])
  const out = await h.run(['--found-key', 'yes'])
  assert.equal(out.data.next?.step, 'app', out.data.message)
})
