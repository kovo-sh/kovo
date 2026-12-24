/** `kovo persona add` in a lab's repo, against a fake Kovo server that stores the added personas (loopback only). */
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import type { TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'

const cli = (name: string): Promise<any> =>
  import(pathToFileURL(resolve(import.meta.dirname, '../../packages/cli/src', `${name}.mjs`)).href)
const PROJECT = '11111111-1111-4111-8111-111111111111'
const APP = 'http://app-a-web:3000'

/** `signIn`: the lab file's block; `secret`: what stdin gives when the command reads it, null for a command without one. */
export async function personaAddLab(
  t: TestContext,
  { signIn, secret }: { readonly signIn: unknown; readonly secret: string | null },
) {
  const [{ labProjectName }, wire, { cmdPersonaAdd }, { createContext }] = await Promise.all(
    ['lab-boot', 'wire', 'persona', 'util'].map(cli),
  )
  const root = mkdtempSync(join(tmpdir(), 'kovo-persona-add-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const [home, repo] = [join(root, 'home'), join(root, 'app-a')]
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  mkdirSync(join(home, 'labs'), { recursive: true })
  writeFileSync(join(repo, '.kovo', 'lab.json'), JSON.stringify({ signIn }))
  const record = { projectId: PROJECT, origin: APP, hostPorts: [] }
  writeFileSync(join(home, 'labs', `${labProjectName(repo)}.json`), JSON.stringify(record))

  const names = new Map(Object.keys(wire.SERVER_FNS).map(name => [wire.serverFnId(name), name]))
  const personas: any[] = []
  /** What `registerPersona` was sent, the secret included. */
  const registered: any[] = []
  const server = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c))
    req.on('end', () => {
      const name = names.get(new URL(req.url ?? '/', 'http://x').pathname.split('/').at(-1))
      let result: unknown = { assets: [{ origin: APP, thirdParty: false }], personas }
      if (name === 'registerPersona') {
        const { data } = wire.decodePayload(JSON.parse(Buffer.concat(chunks).toString('utf8')))
        registered.push(data)
        personas.push({ ...data, id: `id-${data.handle}`, secret: undefined, signInCheck: null })
        result = { id: `id-${data.handle}`, handle: data.handle }
      }
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify(wire.encodePayload({ result }).t))
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  const add = async (flags: Record<string, unknown>) => {
    let stdout = ''
    const write = (text: string) => (stdout += text)
    const ctx = createContext({
      ...{ env: {}, homedir: home, cwd: repo, stdout: write, stderr: () => {} },
    })
    const readStdin = async () => ({ kind: 'text', text: secret })
    const common = { dir: home, url, token: 'a'.repeat(64), json: true }
    const asks = secret === null ? {} : { 'secret-stdin': true }
    const code = await cmdPersonaAdd(ctx, { ...common, ...asks, kind: 'login', ...flags }, [], {
      readStdin,
    })
    const stored = personas.find(p => p.handle === flags['handle'])?.loginConfig
    return { code, message: String(JSON.parse(stdout).data.message), loginConfig: stored }
  }
  return { add, registered }
}
