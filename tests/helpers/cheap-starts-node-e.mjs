/**
 * `node -e <script>` for a test whose stand-in for `docker exec <container> node -e` is called many times. The first call
 * of each script starts Node for real, so a script that only runs in the helper cannot pass; the later ones go to one
 * helper process (`cheap-starts-node-e-process.mjs`), which does the same without starting Node again.
 */
import { fileURLToPath } from 'node:url'
import { spawnAsync } from './spawn-async.ts'
import { startHelper } from './cheap-starts-client.mjs'

const PROCESS = fileURLToPath(new URL('./cheap-starts-node-e-process.mjs', import.meta.url))

/** @param {string} cwd of the helper */
export function nodeEvalRunner(cwd) {
  const { NODE_TEST_CONTEXT: _context, ...env } = process.env
  /** @type {Set<string>} */
  const startedForReal = new Set()
  /** @type {ReturnType<typeof startHelper> | null} */
  let helper = null
  return {
    /**
     * @param {import('node:test').TestContext} t @param {[script: string, ...args: string[]]} call
     * @param {{ cwd: string, input?: string | Uint8Array }} options
     * @returns {Promise<{ status: number | null, stdout: string, stderr: string }>}
     */
    async run(t, [script, ...args], { cwd: from, input }) {
      if (!startedForReal.has(script)) {
        startedForReal.add(script)
        const options = { cwd: from, input, signal: t.signal }
        return spawnAsync(t, process.execPath, ['-e', script, ...args], options)
      }
      helper ??= startHelper(process.execPath, [PROCESS], { cwd, env })
      const message = {
        script,
        args,
        cwd: from,
        input: Buffer.from(input ?? '').toString('base64'),
      }
      return helper.ask(message, t.signal)
    },
    stop: async () => helper?.stop(),
  }
}
