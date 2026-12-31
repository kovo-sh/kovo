/**
 * The lab's Firebase sign-in service for a scripted page (`PageScript.asksFirebase`): it answers each account with the ID token that the
 * test gave it, behind a gate and a certificate of a lab. The page's request passes Kovo's own router and write gate, so Kovo knows
 * who signed in the way it does in a lab. The real service: `firebase-sign-in-lab.ts`.
 */
import { createServer } from 'node:https'
import type { AddressInfo } from 'node:net'
import type { TestContext } from 'node:test'
import type { LabVendorRoutes } from '../../src/domain.ts'
import { connectGate } from './lab-idp-lab.ts'
import { FIREBASE_SIGN_IN } from './scripted-sign-in-browser.ts'

const { createLabCa, issueLeaf }: any = await import('../../packages/cli/src/lab-ca.mjs' as string)
const HOST = new URL(FIREBASE_SIGN_IN).host
// Made at once: a test may set the clock later.
const ca = createLabCa('app-a', Date.now())
const leaf = issueLeaf(ca, [HOST], Date.now())

/** `tokenOf`: the ID token of an account, by its email; null for one that the service does not know. */
export async function scriptedFirebase(
  t: TestContext,
  tokenOf: (email: string) => string | null,
): Promise<LabVendorRoutes> {
  const front = createServer({ cert: leaf.cert, key: leaf.key }, async (req, res) => {
    let raw = ''
    for await (const part of req) raw += String(part)
    const idToken = tokenOf(JSON.parse(raw).email)
    const answer = idToken === null ? {} : { idToken, refreshToken: 'sealed-renewal-token' }
    const headers = { 'content-type': 'application/json' }
    res.writeHead(idToken === null ? 400 : 200, headers).end(JSON.stringify(answer))
  })
  await new Promise<void>(done => front.listen(0, '127.0.0.1', done))
  t.after(() => {
    front.closeAllConnections()
    front.close()
  })
  const { port } = front.address() as AddressInfo
  const proxy = await connectGate(t, new Map([[`${HOST}:443`, port]]))
  const hosts = [{ host: HOST, vendor: 'firebase', label: 'Firebase' }]
  return { kind: 'gate', proxy, caPem: ca.cert as string, hosts }
}
