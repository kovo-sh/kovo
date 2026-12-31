/**
 * For the review of who may show Kovo's sign-in page (`lab-idp-page-vendors-review*.test.ts`): a lab whose services are programs
 * of the test, one server for each host, and a count of what arrived at each. The gate leads to every one of them, whatever the
 * lab's routes say, so nothing stays away because the test cannot be reached.
 */
import { once } from 'node:events'
import type { IncomingMessage } from 'node:http'
import { createServer } from 'node:https'
import type { AddressInfo } from 'node:net'
import { resolve } from 'node:path'
import type { TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import type { LabVendorRoutes } from '../src/domain.ts'
import {
  LAB_IDP_FIELDS,
  LAB_IDP_SIGN_IN_PATH,
  labIdpProof,
} from '../src/server/core/auth/lab-idp-challenge.ts'
import { ACCOUNT } from './helpers/form-login-driver.ts'
import { connectGate } from './helpers/lab-idp-lab.ts'
import type { FlowAnswer } from './helpers/sign-in-flow-app.ts'

const labCa: any = await import(
  pathToFileURL(resolve(import.meta.dirname, '../packages/cli/src/lab-ca.mjs')).href
)

export const PAGE = LAB_IDP_SIGN_IN_PATH
const { account, proof } = LAB_IDP_FIELDS
/** The fields of Kovo's sign-in page, in a form with these attributes. */
export const copyOfPage = (attributes = '', more = ''): string =>
  `<form method="post" ${attributes}><input name="${account}" autocomplete="off">` +
  `<input name="${proof}" autocomplete="off">${more}<button type="submit">Sign in</button></form>`

/** One request as it arrived: its first line, its headers and its body. */
export interface Came {
  readonly method: string
  readonly path: string
  readonly text: string
}
export type Program = (came: Came) => FlowAnswer | Promise<FlowAnswer>

/** `programs` by host. `came`: what arrived at each; `routes`: the lab's routes, by host or as they are. */
export async function reviewLab(t: TestContext, programs: Readonly<Record<string, Program>>) {
  const hosts = Object.keys(programs)
  const ca = labCa.createLabCa('app-a', Date.now())
  const leaf = labCa.issueLeaf(ca, hosts, Date.now())
  const came = new Map<string, Came[]>()
  const ports = new Map<string, number>()
  for (const [host, program] of Object.entries(programs)) {
    const here: Came[] = []
    came.set(host, here)
    const server = createServer(
      { cert: leaf.cert, key: leaf.key },
      async (req: IncomingMessage, res) => {
        const chunks: Buffer[] = []
        for await (const chunk of req) chunks.push(chunk as Buffer)
        const [method, path] = [req.method ?? '', req.url ?? '']
        const body = Buffer.concat(chunks).toString('latin1')
        const one = {
          method,
          path,
          text: [`${method} ${path}`, ...req.rawHeaders, body].join('\n'),
        }
        here.push(one)
        const { status = 200, headers, body: page = '<p>ok</p>' } = await program(one)
        res.writeHead(status, { 'content-type': 'text/html; charset=utf-8', ...headers })
        res.end(`<!doctype html>${String(page)}`)
      },
    )
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    t.after(() => (server.closeAllConnections(), server.close()))
    ports.set(`${host}:443`, (server.address() as AddressInfo).port)
  }
  const proxy = await connectGate(t, ports)
  const routes = (vendors: Readonly<Record<string, string>>): LabVendorRoutes => ({
    ...{ kind: 'gate', proxy, caPem: ca.cert as string },
    hosts: Object.entries(vendors).map(([host, vendor]) => ({ host, vendor, label: vendor })),
  })
  return { came, routes, at: (host: string) => came.get(host) ?? [] }
}

/** How many of `texts` hold a proof of the account for `request`, made for the page of any of `origins`. */
export function proofsIn(
  texts: readonly string[],
  request: string,
  origins: readonly string[],
): number {
  const proofs = origins.map(origin =>
    labIdpProof(ACCOUNT.password, { origin, request }, ACCOUNT.email),
  )
  return texts.filter(text => proofs.some(proof => text.includes(proof))).length
}

/** The shortest part of the password that is counted: shorter ones stand in other words. */
const PART = 6
/** `text`, and what stands in it percent-encoded, in base64 (both alphabets, any offset), in hex, as numbers or backwards. */
function readings(text: string): string[] {
  const plain = [text, text.replaceAll('+', ' ')].map(one =>
    one.replace(/%([0-9a-f]{2})/gi, (_, hex: string) => String.fromCharCode(parseInt(hex, 16))),
  )
  const coded = [text, ...plain].flatMap(one => [
    ...(one.match(/[\w+/-]{8,}/g) ?? []).flatMap(run =>
      [0, 1, 2, 3].map(skip => Buffer.from(run.slice(skip), 'base64').toString('latin1')),
    ),
    ...(one.match(/[0-9a-f]{8,}/gi) ?? []).map(run => Buffer.from(run, 'hex').toString('latin1')),
    ...(one.match(/\d+(?:,\d+)+/g) ?? []).map(run =>
      String.fromCharCode(...run.split(',').map(Number)),
    ),
  ])
  const all = [text, ...plain, ...coded]
  return [...all, ...all.map(one => [...one].reverse().join(''))]
}
const PARTS = Array.from({ length: ACCOUNT.password.length - PART + 1 }, (_, i) =>
  ACCOUNT.password.slice(i, i + PART),
)
/** The requests among `texts` that hold the password or a part of it, in any of the {@link readings}. */
export const withPassword = (texts: readonly string[]): string[] =>
  texts.filter(text => readings(text).some(read => PARTS.some(part => read.includes(part))))
