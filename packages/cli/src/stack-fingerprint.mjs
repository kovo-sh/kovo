// Which Kovo stack setup's start job last brought up (`<kovoHome>/run/stack-started.json`). A start job whose stack
// is unchanged (same images, port, bind, project and bundled stack files) and whose server already answers /health
// only proves the engine runs: it skips loading images and `docker compose up`, which took ~17 s on every
// `kovo setup --json` once a lab was recorded.
import { createHash } from 'node:crypto'
import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { BUNDLED_COMPOSE, BUNDLED_SECCOMP, resolveStackConfig } from './stack.mjs'

const startedPath = home => join(home, 'run', 'stack-started.json')

/**
 * The stack `kovo up` would start now on `ctx.stackRuntime`: the engine, the config, and the bundled compose and
 * seccomp files (a CLI upgrade that changes either, or a switch of sandbox engine, is a changed stack).
 * @param {{ stackRuntime: { engine: string } }} ctx @param {string} home @returns {string} hex SHA-256
 */
export function stackFingerprint(ctx, home) {
  const { tag, kovoImage, workerImage, port, bind, project } = resolveStackConfig(ctx, home, {}, { forUp: true })
  const config = { engine: ctx.stackRuntime.engine, tag, kovoImage, workerImage, port, bind, project }
  const hash = createHash('sha256').update(JSON.stringify(config))
  for (const file of [BUNDLED_COMPOSE, BUNDLED_SECCOMP]) hash.update(readFileSync(file))
  return hash.digest('hex')
}

/**
 * True when the start job last brought up exactly this stack.
 * @param {string} home @param {string} fingerprint @returns {boolean}
 */
export const startedStackUnchanged = (home, fingerprint) => readStarted(home)?.fingerprint === fingerprint

/** The sandbox engine that last ran Kovo; null when none is recorded. @param {string} home @returns {string | null} */
export const startedEngine = home => readStarted(home)?.engine ?? null

/** @param {string} home @returns {{ fingerprint: string, engine?: string } | null} no `engine`: an older CLI wrote it */
function readStarted(home) {
  try {
    return JSON.parse(readFileSync(startedPath(home), 'utf8'))
  } catch (error) {
    // Never started by setup (or an unreadable record): the start job runs in full and records it again.
    if (error?.code === 'ENOENT' || error instanceof SyntaxError) return null
    throw error
  }
}

/**
 * Record the started stack, or forget it (null: the stack is being started and may be half up).
 * @param {string} home @param {{ fingerprint: string, engine: string } | null} started
 */
export function recordStartedStack(home, started) {
  if (started === null) {
    rmSync(startedPath(home), { force: true })
    return
  }
  mkdirSync(join(home, 'run'), { recursive: true, mode: 0o700 })
  writeFileSync(startedPath(home), `${JSON.stringify(started)}\n`)
}
