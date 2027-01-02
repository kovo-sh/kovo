/**
 * A `docker` program on `PATH` for the parts of the product that start one (the shared `LabRunner`, a run session): it hands
 * its words to `engine`, a scripted engine in the test's own process, and prints the answer. A shell script, because a lab
 * and its copies start it a hundred times.
 */
import { mkdirSync, writeFileSync } from 'node:fs'
import type { Socket } from 'node:net'
import { hostname, tmpdir } from 'node:os'
import { join } from 'node:path'
import type { TestContext } from 'node:test'
import type { DockerRunner } from '../../src/server/lab-proxy.ts'
import { fromTest } from './disposable.ts'
import { listenDisposableStream } from '../../src/server/runtime/disposable-handles.ts'

/** Serves `engine` until the test ends; the answer is the `PATH` that finds the program first. */
export async function dockerOnPath(
  t: Pick<TestContext, 'after'>,
  dir: string,
  engine: DockerRunner,
): Promise<string> {
  const answer = (client: Socket): void => {
    let text = ''
    client.on('error', () => client.destroy())
    client.on('data', chunk => {
      text += String(chunk)
      const [count, ...words] = text.split('\0')
      if (words.length <= Number(count)) return // a word, or the end of the last one, is still to come
      engine(words.slice(0, -1)).then(
        out => client.end(`0${out}`),
        (error: unknown) => client.end(`1${String(error)}`),
      )
    })
  }
  const listener = await listenDisposableStream(fromTest(t), answer, { port: 0 })
  if (listener.kind !== 'tcp') throw new Error('the engine listens on no port')
  const info = { Name: hostname(), DockerRootDir: tmpdir(), SecurityOptions: [] }
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  // The product stands still while it asks the first two, and so does the test's process that would answer.
  const program = `#!/usr/bin/env bash
case "$1" in info|version) echo '${JSON.stringify(info)}'; exit;; esac
exec 3<>/dev/tcp/127.0.0.1/${listener.port}
printf '%s\\0' "$#" "$@" >&3
read -r -n1 failed <&3
[ "$failed" = 0 ] && exec cat <&3
cat <&3 >&2
exit 1
`
  writeFileSync(join(bin, 'docker'), program, { mode: 0o755 })
  return `${bin}:${process.env.PATH ?? ''}`
}
