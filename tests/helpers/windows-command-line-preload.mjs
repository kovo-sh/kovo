/**
 * `node --import <this file> <test>`: the guard of `windows-command-line.ts` on the process runner of the CLI itself, so it
 * holds for every command of a test, whatever runner the test gives it. The merge gate runs each `.test.mjs` file this way
 * (`mjs-suite-run.ts`). The CLI knows nothing of it: the three places every command goes through are changed as they load.
 */
import { registerHooks } from 'node:module'

const GUARD = new URL('./windows-command-line.ts', import.meta.url).href
const CLI = new URL('../../packages/cli/src/', import.meta.url).href

/** @type {Record<string, [from: string, to: string][]>} */
const RUNNERS = {
  'util.mjs': [
    [
      '  runner: overrides.runner ?? defaultRunner,',
      '  runner: fittingRunner(overrides.runner ?? defaultRunner),',
    ],
    [
      'export function defaultRunner(command, args, options = {}) {',
      'export const defaultRunner = fittingRunner(spawned)\nfunction spawned(command, args, options = {}) {',
    ],
  ],
  'runtime/windows-host.mjs': [
    ['await ctx.exec(cmd, args, opts)', 'await fittingRunner(ctx.exec)(cmd, args, opts)'],
  ],
}

registerHooks({
  load(url, context, nextLoad) {
    const loaded = nextLoad(url, context)
    const changes = url.startsWith(CLI) ? RUNNERS[url.slice(CLI.length)] : undefined
    if (changes === undefined) return loaded
    let source = String(loaded.source)
    for (const [from, to] of changes) {
      if (source.split(from).length !== 2)
        throw new Error(`${url} runs its commands in another place now: update ${import.meta.url}`)
      source = source.replace(from, () => to)
    }
    return {
      ...loaded,
      source: `import { fittingRunner } from ${JSON.stringify(GUARD)}; ${source}`,
    }
  },
})
