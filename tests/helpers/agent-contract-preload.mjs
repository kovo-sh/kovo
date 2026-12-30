/**
 * `node --import <this file> <test>`: every `kovo.agent/v1` answer that a command of the CLI gives in the test is read with
 * the contract's own parser, whether or not the test looks at that part of it. The merge gate runs each `.test.mjs` file
 * this way (`mjs-suite-run.ts`). The CLI knows nothing of it: its one emitter is changed as it loads.
 */
import { registerHooks } from 'node:module'
import { fileURLToPath } from 'node:url'

const CONTRACT = new URL('../../src/shared/agent-contract/envelope.ts', import.meta.url).href
const EMITTER = new URL('../../packages/cli/src/agent-envelope.mjs', import.meta.url).href
const WRITE = 'stdout.write(`${JSON.stringify(envelope)}\\n`)'

/**
 * Throws where the answer is given, and fails the whole file too: the CLI turns an error into another answer, which the test
 * may expect.
 */
const CHECKED = `
function followsContract(envelope) {
  try {
    // Loaded with the first answer: most processes that load the CLI give none.
    const { parseAgentEnvelope } = createRequire(import.meta.url)(${JSON.stringify(fileURLToPath(CONTRACT))})
    parseAgentEnvelope(JSON.parse(JSON.stringify(envelope)))
  } catch (error) {
    process.once('exit', () => (process.exitCode = 1))
    console.error(\`An answer of kovo \${envelope?.command} breaks the contract: \${error.message}\`)
    throw error
  }
}
`

registerHooks({
  load(url, context, nextLoad) {
    const loaded = nextLoad(url, context)
    if (url !== EMITTER) return loaded
    const source = String(loaded.source)
    if (source.split(WRITE).length !== 2)
      throw new Error(`${url} writes its answers in another way now: update ${import.meta.url}`)
    return {
      ...loaded,
      source:
        "import { createRequire } from 'node:module'\n" +
        source.replace(WRITE, () => `followsContract(envelope)\n  ${WRITE}`) +
        CHECKED,
    }
  },
})
