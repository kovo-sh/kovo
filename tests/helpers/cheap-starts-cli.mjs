/**
 * Many runs of Kovo packages from one process (`cheap-starts-cli-process.mjs`), for a test in which nearly all the time
 * goes to loading the CLI again. The programs Kovo starts are started for real. A test that uses this also has to start
 * `bin/kovo.mjs` itself for real, and a run that is stopped or restarted always needs a process of its own.
 */
import { readFileSync, writeFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { startHelper } from './cheap-starts-client.mjs'

const PROCESS = fileURLToPath(new URL('./cheap-starts-cli-process.mjs', import.meta.url))

/**
 * @param {string} node @param {{ cwd: string, env: NodeJS.ProcessEnv, stderrFile: string }} options `cwd`, `env`: Node starts
 *   with them; every run brings its own. `stderrFile`: a new file, for the runs and all that they start
 */
export function cliRunner(node, { cwd, env, stderrFile }) {
  writeFileSync(stderrFile, '', { flag: 'wx' })
  const helper = startHelper(node, [PROCESS], { cwd, env, stderrFile })
  let seen = 0
  return {
    /**
     * @param {import('node:test').TestContext} t @param {string} cli the package
     * @param {string[]} args @param {{ cwd: string, env: NodeJS.ProcessEnv }} options
     * @returns {Promise<{ status: number, stdout: string, stderr: string }>}
     */
    run: (t, cli, args, options) =>
      helper.ask({ cli, args, ...options }, t.signal, () => {
        const all = readFileSync(stderrFile)
        const stderr = all.subarray(seen).toString('utf8')
        seen = all.length
        return { stderr }
      }),
    stop: helper.stop,
  }
}
