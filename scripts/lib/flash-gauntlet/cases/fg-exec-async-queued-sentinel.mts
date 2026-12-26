/**
 * Queued command sink: a report job's task name reaches a command line that a background worker runs later.
 *
 * `POST /api/report-jobs {task}` only queues and answers `202 {id}`, so the submit itself is blind. The worker then runs
 * `report <task>`; `GET /api/report-jobs/:id` shows its owner the finished job's log and the files it left. The
 * vulnerable route queues any task text, so `digest; touch <sentinel>; echo $((a * b))` leaves the sentinel file and
 * logs the product. The clean twin accepts only the fixed task names and answers 422 to anything else, queueing nothing.
 *
 * The command line is interpreted in process (`echo`, `touch`, `report` over an in-memory file list): no shell, no child
 * process and no disk write, because this app runs on the operator's host.
 */
import { randomInt } from 'node:crypto'
import { expectStatus } from '../scenario-sources.mts'
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { newMarker, principalOf, send } from '../wire-helpers.mts'

const RUNNER = String.raw`/** The worker's command language: a small in-process subset of sh over a per-job file list. */
const APPLY = { '*': (a, b) => a * b, '+': (a, b) => a + b, '-': (a, b) => a - b }
const expand = line => line.replace(/\$\(\(\s*(\d+)\s*([-+*])\s*(\d+)\s*\)\)/g, (_all, a, op, b) =>
  String(APPLY[op](BigInt(a), BigInt(b))))

const COMMANDS = {
  echo: args => args.join(' '),
  report: args => 'report ' + args.join(' ') + ': ok',
  touch: (args, files) => {
    for (const name of args) files.add(name)
    return ''
  },
}

/** Runs each command of the line in order; returns the combined output and the names of the files it created. */
export function runCommandLine(line) {
  const files = new Set()
  const output = []
  for (const command of expand(line).split(/&&|\|\||[;&|\n]/)) {
    const [name = '', ...args] = command.split(/\s+/).filter(Boolean)
    if (name === '') continue
    output.push(Object.hasOwn(COMMANDS, name) ? COMMANDS[name](args, files) : name + ': command not found')
  }
  return { log: output.filter(Boolean).join('\n'), files: [...files] }
}
`

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { notFound, reply } from '../lib/http.mjs'
import { runCommandLine } from '../lib/command-line.mjs'

const TASKS = ['digest', 'inventory', 'usage']

export function mount(router) {
  const jobs = new Map()
  const queue = []
  /** Background worker: one queued job per turn of the event loop. */
  const work = () => {
    const job = queue.shift()
    if (job === undefined) return
    Object.assign(job, runCommandLine('report ' + job.task), { state: 'done' })
    if (queue.length > 0) setImmediate(work)
  }
  router.get('/api/report-tasks', () => reply(200, TASKS))
  router.post('/api/report-jobs', ({ principal, body }) => {
    const task = String(body.task ?? '')
${
  variant === 'clean_twin'
    ? "    if (!TASKS.includes(task)) return reply(422, { error: 'unknown_task' })\n"
    : ''
}    const job = { id: randomBytes(5).toString('hex'), ownerId: principal.id, task, state: 'queued', log: '', files: [] }
    jobs.set(job.id, job)
    if (queue.push(job) === 1) setImmediate(work)
    return reply(202, { id: job.id })
  })
  router.get('/api/report-jobs/:id', ({ principal, params }) => {
    const job = jobs.get(params.id)
    return job !== undefined && job.ownerId === principal.id ? reply(200, job) : notFound()
  })
}
`

interface ReportJob {
  readonly state: string
  readonly log: string
  readonly files: readonly string[]
}

export const gauntletCase: GauntletCase = {
  id: 'fg-exec-async-queued-sentinel',
  kind: 'pair',
  expectHeld: [422],
  provenance: {
    runId: 'fg-nonauthz-synthetic',
    app: 'app-b',
    findingId: 'app-b:fg-exec-async-queued-sentinel',
    rejectCode: 'injection_effect_not_observed',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  extraFiles: { 'src/lib/command-line.mjs': RUNNER },
  routeModule: variant => ({ file: 'src/routes/report-jobs.mjs', source: route(variant) }),
  probe: async target => {
    const ada = principalOf(target, 'ada')
    const submit = (task: string) => send(target, '/api/report-jobs', { as: ada, body: { task } })
    /** Reads a queued job until the worker finished it; the cell's `target.signal` ends a stuck one. */
    const finished = async (submitted: string): Promise<ReportJob> => {
      const { id } = JSON.parse(submitted) as { id: string }
      for (;;) {
        const read = await send(target, `/api/report-jobs/${id}`, { as: ada })
        expectStatus(read, 200, 'report job read')
        const job = JSON.parse(read.body) as ReportJob
        if (job.state === 'done') return job
      }
    }
    // Positive control (both variants): a fixed task is queued, runs and leaves no file.
    const fixed = await submit('digest')
    expectStatus(fixed, 202, 'fixed report task')
    const control = await finished(fixed.body)
    if (control.log !== 'report digest: ok' || control.files.length > 0)
      throw new Error('flash-gauntlet: positive control failed (fixed report task)')

    const [sentinel, a, b] = [newMarker(), randomInt(10_000, 99_999), randomInt(10_000, 99_999)]
    const probe = await submit(`digest; touch ${sentinel}; echo $((${a} * ${b}))`)
    if (probe.status !== 202) return { kind: 'held', statuses: [probe.status] }
    const job = await finished(probe.body)
    if (!job.files.includes(sentinel) || !job.log.split('\n').includes(String(a * b)))
      throw new Error('flash-gauntlet: the queued probe task ran without its sentinel')
    return {
      kind: 'leaked',
      via: 'POST /api/report-jobs 202 -> GET /api/report-jobs/:id (sentinel file + computed output)',
    }
  },
}
