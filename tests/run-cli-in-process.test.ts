/** helpers/run-cli-in-process.ts: what each run sees of its process, and what the process is like afterwards. */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { homedir } from 'node:os'
import { test } from 'node:test'
import { runCliBeside, runCliInProcess } from './helpers/run-cli-in-process.ts'

const ROOT = import.meta.dirname
const seen = () => {
  const child = spawnSync('sh', ['-c', 'echo "$WHO $PWD"'], { encoding: 'utf8' }).stdout.trim()
  return [process.env.WHO, homedir(), process.cwd(), process.argv[1], child].join(' ')
}

test('runs beside each other and one in turn see their own process, and leave it as it was', async () => {
  const fields = ['env', 'argv', 'execArgv', 'stdin', 'exit', 'cwd'] as const
  const own = () => fields.map(f => Object.getOwnPropertyDescriptor(process, f))
  const [before, outside] = [own(), seen()]
  const all = Promise.withResolvers<void>()
  let inside = 0
  const main = async () => {
    if (++inside === 3) all.resolve()
    await all.promise
    console.log(seen())
    return 3
  }
  const beside = (who: string, cwd: string) =>
    runCliBeside(main, [], { script: `/${who}`, cwd, env: { ...process.env, WHO: who, HOME: who } })
  const runs = [
    beside('a', '/'),
    beside('b', '/usr'),
    runCliInProcess(main, [], { script: '/c', cwd: ROOT, env: { WHO: 'c', HOME: 'c' } }),
  ]
  await all.promise
  const said = (await Promise.all(runs)).map(r => `${r.status} ${r.stdout}`)
  const line = (who: string, cwd: string) => `3 ${who} ${who} ${cwd} /${who} ${who} ${cwd}\n`
  assert.deepEqual(said, [line('a', '/'), line('b', '/usr'), line('c', ROOT)])
  assert.deepEqual([own(), seen()], [before, outside])
})

test('a run that leaves a signal handler fails', async t => {
  const handler = () => {}
  t.after(() => process.off('SIGTERM', handler))
  const main = () => void process.on('SIGTERM', handler)
  await assert.rejects(runCliInProcess(main, []), /left signal handlers/)
})
