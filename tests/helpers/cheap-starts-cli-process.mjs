/**
 * The helper process behind `cheap-starts-cli.mjs`: runs commands of Kovo packages, one after the other, as the
 * `bin/kovo.mjs` of the package does. Each has the working folder, the whole environment (so the home folder too), and stdout
 * of its own; stderr is the file this process has as fd 2, which the programs that Kovo starts inherit. What the runs of one
 * package share is its loaded modules.
 */
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { answer, onCall } from './cheap-starts-channel.mjs'

onCall(async ({ cli, args, cwd, env }) => {
  for (const name of Object.keys(process.env))
    if (!Object.hasOwn(env, name)) delete process.env[name]
  Object.assign(process.env, env)
  process.chdir(cwd)
  let stdout = ''
  const write = process.stdout.write
  process.stdout.write = chunk => {
    stdout += chunk
    return true
  }
  process.exitCode = undefined
  let status = 1
  try {
    const { runCli } = await import(pathToFileURL(join(cli, 'src', 'cli.mjs')).href)
    status = Number((await runCli(args)) ?? 0)
  } catch (error) {
    // `node bin/kovo.mjs` would print it and exit with 1.
    process.stderr.write(`${error?.stack ?? error}\n`)
  } finally {
    process.stdout.write = write
  }
  answer({ status, stdout })
})
