/**
 * The unchanged browser files of the `firebase` library, as npm has them, in the versions a test names. They come from a small image
 * with pinned packages, which is gone after the test; nothing of them runs outside a browser.
 */
import { execFile } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import type { TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { promisify } from 'node:util'

const { GATE_IMAGE }: any = await import(
  pathToFileURL(resolve(import.meta.dirname, '../../packages/cli/src/node-image.mjs')).href
)
const docker = async (args: string[]) =>
  (await promisify(execFile)('docker', args, { maxBuffer: Infinity })).stdout

/** By version and part. A version before 9 has one form, a script; the later ones are modules. */
export type FirebaseLibraries<Version extends string> = Readonly<
  Record<Version, Readonly<Record<'app' | 'auth' | 'firestore', string>>>
>

export async function firebaseLibraries<Version extends string>(
  t: TestContext,
  versions: readonly Version[],
): Promise<FirebaseLibraries<Version>> {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-firebase-library-'))
  const image = `kovo-test-firebase-library-${randomBytes(4).toString('hex')}`
  t.after(async () => {
    rmSync(dir, { recursive: true, force: true })
    await docker(['image', 'rm', '--force', image])
  })
  const packages = versions.map((version, i) => `v${i}@npm:firebase@${version}`).join(' ')
  writeFileSync(
    join(dir, 'Dockerfile'),
    `FROM ${GATE_IMAGE}\nWORKDIR /app\nRUN npm install --ignore-scripts --no-audit --no-fund ${packages}\nUSER node\n`,
  )
  await docker(['build', '--tag', image, dir])
  const print = `const { readFileSync } = require('fs')
    const of = i => Object.fromEntries(['app', 'auth', 'firestore'].map(name =>
      [name, readFileSync('node_modules/v' + i + '/firebase-' + name + '.js', 'utf8')]))
    process.stdout.write(JSON.stringify(Object.fromEntries(${JSON.stringify(versions)}.map((version, i) => [version, of(i)]))))`
  const run = ['run', '--rm', '--network', 'none', '--cap-drop', 'ALL', image, 'node', '-e', print]
  return JSON.parse(await docker(run))
}
