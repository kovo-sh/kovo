/**
 * The plain Docker suites of one landing or pre-queue check (mac-docker-suites.mts), side by side in the Linux VM of one
 * free Mac. merge-stream.sh `run_docker_suites` starts it beside the runners of the suites (merge-docker-suite.mts), which
 * wait for its answers (mac-docker-answer.mts):
 *
 *   - passed: the suite's pass, for a landing of any branch;
 *   - failed, or out of time: the suite runs once more on a Linux worker, and the two-machine rule decides;
 *   - linux: no result. The suite runs there at once, as without a Mac. It is the answer to every suite when the group gets
 *     no Mac, the VM does not start, the commit or its packages do not get in or its Node is not the pinned one, and to a suite
 *     whose image is missing (none is ever pulled). Once the Mac is lost, it is the answer to all that have not started.
 *
 * Which Macs: those with `dockerVm` in the compute pool (pool-registry.mts); none of them, and nothing here starts. A landing
 * takes none that is `gateDisabled`. The group has its Mac to itself (pool-scheduler `alone`) under one lease, renewed while
 * it runs and given back once the VM is stopped or the Mac cannot be reached (mac-docker-vm.mts); the log says which. When
 * none is free, the group waits up to MAC_GROUP_WAIT_MS for the next one that is given back, and not at all when every Mac
 * is gone (mac-docker-wait.mts). The suites' runners wait with it: their own time starts on the machine that runs them. A
 * released Mac goes to a landing before a pre-queue check, and a landing goes first as on the workers: while one of its
 * suites stands (docker-landing-stand.mts), the lane stops a pre-queue check, this process included.
 *
 *   node scripts/lib/mac-docker-group.mts --lane <landing|pre-queue> --repo <dir> --base <sha> --tip <sha> --answers <dir> <suite>...
 *   node scripts/lib/mac-docker-group.mts --try <node> [--vm <name>] [<suite>...]
 *
 * `--try`: the plain suites of this checkout's commit (or those named) on that one Mac, without a landing and whether or not
 * its entry names a VM. It prints each answer, and a failure's output.
 *
 * Exit: 0 (`--try`: every suite passed), 1 `--try` and one did not, 2 usage, 143 stopped. The lane reads the answers only.
 */
import { spawnSync } from 'node:child_process'
import { parseArgs } from 'node:util'
import { MAC_DOCKER_GROUP_TAG } from './docker-landing-lane.mts'
import { redact } from './log-redact.mts'
import { giveMacAnswer, type MacAnswer } from './mac-docker-answer.mts'
import { plainDockerSuites } from './mac-docker-suites.mts'
import { macForGroup, REAL_CLOCK } from './mac-docker-wait.mts'
import { type Commit, type MacVm, openVm, type VmSuite } from './mac-docker-vm.mts'
import { suiteRecordsOf } from './merge-batch-known-red-container.mts'
import { type DockerLane, isLane, LANE_PRIORITY } from './merge-docker-suite.mts'
import { assertNever } from './merge-infra-verdict.mts'
import { leasesDisabled } from './pool-leases.mjs'
import { loadPoolConfig, type PoolNodeConfig } from './pool-registry.mts'
import { withPlacementLane } from './pool-scheduler-priority.mts'
import { joinShardLine, shardLineBoard } from './pre-enqueue-shard-line.mts'
import { holdShardLease, preEnqueuePoolLibs } from './pre-enqueue-shard-run.mts'
import { quoteUntrustedLines, visibleText } from './tests-only-trust.mts'
import { openMachineWake } from './tests-only-wake.mts'

/** Measured 2026-12-31 on one M6 Mac: 39 suites in 207 to 216 s at four at once, in a VM of 7 GB. */
const AT_ONCE = 4
const WHY_RE = /^suite failed because: (.*)$/gm

interface Mac {
  readonly node: PoolNodeConfig
  readonly vm: string
}
interface Group {
  readonly lane: DockerLane
  readonly macs: readonly Mac[]
  readonly commit: Commit
  readonly suites: ReadonlyMap<string, readonly string[]>
  readonly answer: (suite: string, answer: MacAnswer) => void
  readonly stop: AbortSignal
}

const say = (line: string) => void process.stderr.write(`${redact(line)}\n`)

function git(repo: string, ...args: string[]): string {
  const r = spawnSync('git', ['-C', repo, ...args], { encoding: 'utf8' })
  if (r.status !== 0) throw new Error(`git ${args[0]}: ${r.stderr || String(r.error ?? r.signal)}`)
  return r.stdout.trim()
}
const commitOf = (repo: string, base: string, tip: string): Commit => ({
  repo,
  tip: git(repo, 'rev-parse', '--verify', `${tip}^{commit}`),
  tree: git(repo, 'rev-parse', '--verify', `${tip}^{tree}`),
  base: git(repo, 'rev-parse', '--verify', `${base}^{commit}`),
})

/** The VM's words are data: every line of them is marked, so none can look like a line of the lane. */
function answerOf(got: VmSuite, node: string): MacAnswer {
  switch (got.kind) {
    case 'passed':
      return { kind: 'passed', node }
    case 'no_verdict':
      return { kind: 'linux' }
    case 'failed':
    case 'timed_out': {
      const text = quoteUntrustedLines(got.text).trimEnd()
      const why = [...text.matchAll(WHY_RE)].at(-1)?.[1] ?? text.split('\n').at(-1) ?? ''
      const output = text.replace(/^/gm, `${node} | `)
      return { kind: got.kind, node, why, output }
    }
    default:
      return assertNever(got)
  }
}

/** Every suite in `vm`; `linux` hears why a suite, or all that were left, have no result there. */
async function runSuites(g: Group, node: string, vm: MacVm): Promise<string> {
  const queue = [...g.suites]
  const count = { passed: 0, failed: 0, timed_out: 0, linux: 0 }
  let lost = false
  const answer = (suite: string, a: MacAnswer) => {
    count[a.kind]++
    g.answer(suite, a)
  }
  const worker = async () => {
    for (let next = queue.shift(); next; next = queue.shift()) {
      const [suite, images] = next
      const got = lost || g.stop.aborted ? null : await vm.runSuite(g.commit, suite, images)
      if (g.stop.aborted) return
      if (got?.kind === 'no_verdict') {
        lost ||= got.broken
        const why = visibleText(got.text).trim().split('\n').at(-1)
        say(`mac-docker-group: ${suite} has no result on ${node}, so Linux runs it: ${why}`)
      }
      answer(suite, got ? answerOf(got, node) : { kind: 'linux' })
    }
  }
  await Promise.all(Array.from({ length: AT_ONCE }, worker))
  const { passed, failed, timed_out, linux } = count
  return `passed=${passed} failed_to_linux=${failed + timed_out} no_result_to_linux=${linux}`
}

async function runGroup(g: Group): Promise<void> {
  const rows = g.macs.map(({ node }) => node)
  const lib = await preEnqueuePoolLibs()
  const { env } = process
  const got = await macForGroup({
    ...{ lib, rows, lane: g.lane, clock: REAL_CLOCK, stop: g.stop },
    line: joinShardLine(shardLineBoard(env), withPlacementLane(env, LANE_PRIORITY[g.lane]), say),
    wake: openMachineWake({ nodes: rows.map(n => n.name), env, say }),
    pollMs: lib.placementTunables().pollSec * 1000,
  })
  const about = `suites=${g.suites.size} waited=${got.waitedSec}`
  if (got.kind === 'stopped') return say(`${MAC_DOCKER_GROUP_TAG} node=none ${about}: stopped`)
  const toLinux = () => {
    for (const suite of g.suites.keys()) g.answer(suite, { kind: 'linux' })
  }
  if (got.kind === 'none') {
    toLinux()
    return say(`${MAC_DOCKER_GROUP_TAG} node=none ${about}: no Mac is free, ${got.why}`)
  }
  const { pick } = got
  const mac = g.macs.find(m => m.node.name === pick.node)
  if (!mac) throw new Error(`the pool picked ${pick.node}, which is no Mac of this group`)
  const { name, host = name } = mac.node
  const began = performance.now()
  const work = async (): Promise<string> => {
    const vm = openVm(host, mac.vm, g.stop)
    try {
      const why = (await vm.ready) ?? (await vm.sendTree(g.commit))
      if (why === null) return await runSuites(g, name, vm)
      // Before the VM is stopped: nobody waits for that.
      if (!g.stop.aborted) toLinux()
      return `not_used: ${quoteUntrustedLines(why)}`
    } finally {
      const how = quoteUntrustedLines(await vm.close()).trimEnd()
      say(`mac-docker-group: the lease of ${name} ends: ${how}`)
    }
  }
  const end = await holdShardLease(pick.leaseId, work, say)
  const seconds = Math.round((performance.now() - began) / 1000)
  say(`${MAC_DOCKER_GROUP_TAG} node=${name} ${about} seconds=${seconds} ${end}`)
}

/** What `argv` asks for; null: nothing to do (no Mac is set up for it, or no suite is plain). Every other suite goes to Linux. */
function groupOf(argv: readonly string[], stop: AbortSignal): Group | null {
  const { values: o, positionals } = parseArgs({
    args: [...argv],
    allowPositionals: true,
    options: {
      ...{ lane: { type: 'string' }, repo: { type: 'string' }, base: { type: 'string' } },
      ...{ tip: { type: 'string' }, answers: { type: 'string' } },
      ...{ try: { type: 'string' }, vm: { type: 'string' } },
    },
  })
  const nodes = loadPoolConfig({ includeTestsOnlyNodes: true, warn: () => {} })
  if (o.try !== undefined) {
    const node = nodes.find(n => n.name === o.try && n.os === 'darwin')
    const vm = o.vm ?? node?.dockerVm
    if (!node || !vm) throw new Error(`no Mac ${o.try} in the compute pool, or no VM named`)
    const plain = plainDockerSuites(process.cwd(), ['HEAD'])
    const suites = [...plain].filter(([s]) => !positionals.length || positionals.includes(s))
    const answer = (suite: string, a: MacAnswer) => {
      if (a.kind !== 'passed') process.exitCode = 1
      const printed = 'output' in a ? `\n${a.output}` : ''
      process.stdout.write(redact(`${a.kind} ${suite}${printed}\n`))
    }
    const commit = commitOf(process.cwd(), 'HEAD', 'HEAD')
    return {
      lane: 'pre-queue',
      macs: [{ node, vm }],
      commit,
      suites: new Map(suites),
      answer,
      stop,
    }
  }
  const { lane, repo, base, tip, answers } = o
  if (!isLane(lane) || !repo || !base || !tip || !answers || positionals.length === 0)
    throw new Error(
      'usage: mac-docker-group.mts --lane <landing|pre-queue> --repo <dir> --base <sha> --tip <sha> ' +
        '--answers <dir> <suite>... | --try <node> [--vm <name>] [<suite>...]',
    )
  const macs = nodes.flatMap(node =>
    node.dockerVm === undefined || (lane === 'landing' && node.gateDisabled) || leasesDisabled()
      ? []
      : [{ node, vm: node.dockerVm }],
  )
  if (macs.length === 0) return null
  const answer = (suite: string, a: MacAnswer) => giveMacAnswer(answers, suite, a)
  const plain = plainDockerSuites(repo, [base, tip])
  const suites = new Map<string, readonly string[]>()
  const records = suiteRecordsOf(process.env)
  for (const suite of positionals) {
    if (records?.settled(suite)) continue // its runner waits for no answer
    const images = plain.get(suite)
    if (images) suites.set(suite, images)
    else answer(suite, { kind: 'linux' })
  }
  if (suites.size === 0) return null
  return { lane, macs, commit: commitOf(repo, base, tip), suites, answer, stop }
}

if (import.meta.main) {
  const stop = new AbortController()
  // The lane ends its processes with SIGTERM and gives them time: the Mac is cleaned and given back first.
  for (const signal of ['SIGTERM', 'SIGINT', 'SIGHUP'] as const)
    process.on(signal, () => {
      process.exitCode = 143
      stop.abort()
    })
  try {
    const group = groupOf(process.argv.slice(2), stop.signal)
    if (group) await runGroup(group)
  } catch (err) {
    say(`mac-docker-group: ${(err as Error).message}`)
    process.exitCode = 2
  }
}
