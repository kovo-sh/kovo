// A docker program for the tests of an orderly shutdown, for `$FAKE_DOCKER/containers.json` and `$FAKE_DOCKER/log`. A container has an
// `id`, a `project`, a `restart` policy, and maybe a `service` name or `standIn`: the label of Kovo's stand-ins.

/** The docker program: containers in a JSON file, and every stop in a log. `compose stop` stops a project's services in turn. */
export const FAKE_DOCKER = `#!${process.execPath}
const { appendFileSync, existsSync, readFileSync, renameSync, writeFileSync } = require('node:fs')
const [file, log] = [process.env.FAKE_DOCKER + '/containers.json', process.env.FAKE_DOCKER + '/log']
if (!existsSync(file)) { console.error('Cannot connect to the Docker daemon'); process.exit(1) }
// Another docker program can read it at any moment, and never finds half a file.
const save = list => { writeFileSync(file + '.' + process.pid, JSON.stringify(list)); renameSync(file + '.' + process.pid, file) }
const args = process.argv.slice(2)
const all = JSON.parse(readFileSync(file, 'utf8'))
const project = (args.find(a => a.startsWith('label=')) ?? '').split('=')[2]
if (args[0] === 'ps') {
  const ids = args.filter(a => a.startsWith('id=')).map(a => a.slice(3))
  const listed = c => (c.running || /^-(a|aq)$/.test(args[1])) && (ids.length === 0 || ids.includes(c.id))
  const found = all.filter(c => listed(c) && (project === undefined || c.project === project))
  console.log(found.map(c => (args.some(a => /^-a?q$/.test(a)) ? c.id : c.project + (args.some(a => a.endsWith('{{.Names}}')) ? ' ' + c.project + '-' + c.id + '-1' : ''))).join('\\n'))
} else if (args[0] === 'container' && args[1] === 'inspect') {
  const state = c => ({ Status: c.running ? 'running' : 'exited', ExitCode: 0, Error: '', StartedAt: '2026-01-01T00:00:00Z' })
  for (const c of all.filter(c => args.includes(c.id)))
    console.log(JSON.stringify({
      id: c.id, policy: { Name: c.restart, MaximumRetryCount: 0 }, state: state(c), memory: 0, swap: c.swap ?? 0,
      mode: 'bridge', networks: { bridge: { NetworkID: 'n1' }, ...(c.missing ? { [c.missing]: { NetworkID: '' } } : {}) },
    }))
} else if (args[0] === 'update' && ['--restart', '--memory-swap'].includes(args[1])) {
  const change = args[1] === '--restart' ? { restart: args[2] } : { swap: Number(args[2]) }
  for (const c of all) if (args.includes(c.id)) Object.assign(c, change)
  save(all)
} else if (args[0] === 'inspect' && args[2] === '{{json .Config.StopTimeout}}') {
  for (const c of all.filter(c => args.includes(c.id))) console.log(JSON.stringify(c.stopTimeout ?? null))
} else if (args[0] === 'inspect') {
  if (!args[2].startsWith('{{or .HostConfig.RestartPolicy.Name "no"}} ')) throw new Error('unexpected format ' + args[2])
  const isHelper = c => args[2].includes('"' + c.service + '"') || (c.standIn && args[2].includes('"sh.kovo.emulate-seed"'))
  for (const c of all.filter(c => args.includes(c.id))) console.log([c.restart, c.project, isHelper(c) ? 'helper' : 'app', c.id].join(' '))
} else if (args[0] === 'network' && ['connect', 'disconnect'].includes(args[1])) {
  // Docker takes the name of a network it does not have, for a container that does not run.
  const [name, id] = args.slice(-2)
  const now = JSON.parse(readFileSync(file, 'utf8'))
  const c = now.find(c => c.id === id && !c.running)
  if (c === undefined) { console.error('network ' + name + ' not found'); process.exit(1) }
  c.missing = args[1] === 'connect' ? name : undefined
  save(now)
} else if (args[0] === 'compose' && args[1] === '-p' && args[3] === 'stop' && args.length === 4) {
  appendFileSync(log, 'orderly stop of ' + args[2] + '\\n')
  // Another lab's stop runs at the same time.
  const now = JSON.parse(readFileSync(file, 'utf8'))
  for (const c of now) if (c.project === args[2]) Object.assign(c, { running: false, byHand: true })
  save(now)
} else if (args[0] === 'start') {
  const asked = all.filter(c => args.includes(c.id))
  const refused = c => (c.swap > 0 ? 'You should always set the Memory limit when using Memoryswap limit, see usage' : c.missing && 'network ' + c.missing + ' not found')
  for (const c of asked.filter(c => !refused(c))) Object.assign(c, { running: true, byHand: false })
  save(all)
  for (const c of asked.filter(refused)) { console.error(refused(c)); process.exitCode = 1 }
} else throw new Error('unexpected docker ' + args.join(' '))
`
