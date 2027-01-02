// The cheap signal that a lab the last full probe saw answering is still up, for `kovo setup --json` and `kovo status`
// calls on a finished setup. The full check proves the engine (on the Kovo VM several ssh logins) and then runs `node`
// inside the Kovo container to reach the lab: many seconds on a small machine, repeated on every call. What that
// answer depends on is the stack and the containers behind it, so a full probe that passed records both in
// `<kovoHome>/run/live-proof.json`; while the stack is unchanged and one `docker inspect` still finds every one of those
// containers running since the same instant, the answer stands. It is recorded only while all of the lab runs, also what Kovo added to
// it (`lab-helpers.mjs`), so one of those that stops ends it too. A reboot, an engine restart, an upgrade, `kovo lab down`
// or a crashed app changes one of them, and the full probe runs again. Never based on how old the proof is.
import { mkdirSync } from 'node:fs'
import { join } from 'node:path'
import { labEngine, labProjectName } from './lab-engine.mjs'
import { labRunning } from './lab-helpers.mjs'
import { kovoContainer } from './lab-network.mjs'
import { readLabRecord } from './lab-record.mjs'
import { readPrivateFile, writePrivateFile } from './private-file.mjs'
import { resolveStackConfig, stackRuntime } from './stack-engine.mjs'
import { stackFingerprint, startedStackUnchanged } from './stack-fingerprint.mjs'

/** v1 was also recorded while helpers of the lab were off. */
const PROOF_SCHEMA = 'kovo.live-proof/v2'
const proofPath = home => join(home, 'run', 'live-proof.json')

/**
 * @typedef {import('./lab-network.mjs').LabEngine} LabEngine
 * @typedef {{ id: string, startedAt: string }} RunningContainer
 * @typedef {{ kind: 'observed', origin: string, containers: RunningContainer[] } | { kind: 'unknown' }} Observation
 *   `unknown`: no lab record, a part of the lab is off, or the engine did not name running containers (nothing to prove from)
 * @typedef {{ engine: string, dockerHost: string | null, docker: string[] }} RuntimeRecord `docker`: its docker argv prefix
 * @typedef {RuntimeRecord & { schema: typeof PROOF_SCHEMA, repo: string, origin: string,
 *   containers: RunningContainer[] }} Proof `containers`: the Kovo server first
 */

/** How to reach the engine Kovo drives now, for a later call. @param {object} ctx @param {string} home @returns {Promise<RuntimeRecord>} */
export async function runtimeRecord(ctx, home) {
  const runtime = await stackRuntime(ctx, resolveStackConfig(ctx, home))
  const dockerHost = 'dockerHost' in runtime ? runtime.dockerHost : null
  return { engine: runtime.engine, dockerHost, docker: runtime.dockerArgv([]) }
}

/** A recorded engine as a `stackRuntime`, without proving that it runs. @param {RuntimeRecord} record */
export const recordedRuntime = ({ engine, dockerHost, docker }) => ({
  kind: 'ready',
  engine,
  dockerHost,
  dockerArgv: args => [...docker, ...args],
  composeArgv: args => [...docker, 'compose', ...args],
  // The VM's dashboard forward lasts as long as the VM, which the unchanged containers show never restarted.
  publish: async () => ({ kind: 'ok' }),
})

/**
 * The containers as they run now, or null when one is gone, not running, unhealthy, or unreadable.
 * @param {LabEngine} engine @param {string[]} ids @returns {Promise<RunningContainer[] | null>}
 */
async function inspectRunning(engine, ids) {
  const res = await engine.docker(['inspect', '--type', 'container', '--format', '{{json .State}}', ...ids])
  if (res.code !== 0) return null
  const lines = res.stdout.split('\n').filter(line => line.trim() !== '')
  if (lines.length !== ids.length) return null
  const states = lines.map(line => JSON.parse(line))
  if (states.some(s => s.Status !== 'running' || s.Health?.Status === 'unhealthy')) return null
  return states.map((s, i) => ({ id: ids[i], startedAt: String(s.StartedAt) }))
}

/**
 * The Kovo server and lab containers running now: read before a full probe, saved when it finds the lab live.
 * @param {LabEngine} engine @param {string} home @param {string} repo @returns {Promise<Observation>}
 */
async function observe(engine, home, repo) {
  const project = labProjectName(repo)
  const record = readLabRecord(home, project)
  if (record === null || record.origin === '') return { kind: 'unknown' }
  const [kovo, lab] = await Promise.all([
    kovoContainer(engine),
    labRunning(engine, project, record.restore),
  ])
  if (kovo.kind === 'failed' || lab.kind !== 'whole' || lab.ids.length === 0) return { kind: 'unknown' }
  const containers = await inspectRunning(engine, [kovo.id, ...lab.ids])
  return containers === null ? { kind: 'unknown' } : { kind: 'observed', origin: record.origin, containers }
}

/**
 * Record what a full probe that found the lab live saw, and how to reach that engine without proving it again.
 * @param {object} ctx @param {string} home @param {string} repo @param {Extract<Observation, { kind: 'observed' }>} seen
 */
async function save(ctx, home, repo, { origin, containers }) {
  /** @type {Proof} */
  const proof = { schema: PROOF_SCHEMA, repo, origin, containers, ...(await runtimeRecord(ctx, home)) }
  mkdirSync(join(home, 'run'), { recursive: true, mode: 0o700 })
  writePrivateFile(proofPath(home), `${JSON.stringify(proof)}\n`)
}

/** @param {string} home @returns {Proof | null} */
function readProof(home) {
  try {
    const parsed = JSON.parse(readPrivateFile(proofPath(home)))
    return parsed?.schema === PROOF_SCHEMA ? parsed : null
  } catch (error) {
    // No proof yet, or an unreadable one: the full probe runs and records it again.
    if (error?.code === 'ENOENT' || error instanceof SyntaxError) return null
    throw error
  }
}

/**
 * True while the recorded proof stands for `repo`'s lab. Costs one `docker inspect`, which also shows the engine answers.
 * @param {object} ctx @param {string} home @param {string} repo @returns {Promise<boolean>}
 */
async function holds(ctx, home, repo) {
  const proof = readProof(home)
  if (proof === null || proof.repo !== repo) return false
  if (readLabRecord(home, labProjectName(repo))?.origin !== proof.origin) return false
  const recorded = { ...ctx, stackRuntime: recordedRuntime(proof) }
  if (!startedStackUnchanged(home, stackFingerprint(recorded, home))) return false
  const now = await inspectRunning(labEngine(recorded, home), proof.containers.map(c => c.id))
  return now !== null && now.every((c, i) => c.startedAt === proof.containers[i].startedAt)
}

/** The Kovo server (id and start time) of the recorded proof; null without one. @param {string} home @returns {string | null} */
function server(home) {
  const kovo = readProof(home)?.containers[0]
  return kovo === undefined ? null : `${kovo.id} ${kovo.startedAt}`
}

export const liveProof = Object.freeze({ observe, save, holds, server })
