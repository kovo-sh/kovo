/**
 * A `browser_exec` round whose stored write commits by Post-Redirect-Get: the viewer's clean twin, the writer's `302`
 * form post, the viewer's executing load. Synthetic ledger; the secrets stand for what a real form and session carry.
 */
import type { WireBindingHmac } from '../../src/server/core/ports/kernel-host-ports.ts'
import type { RawFactExchangeInput } from '../../src/server/kernel/fact-graph/types.ts'
import type { CausalProofRequest } from '../../src/server/kernel/index.ts'
import { browserSinkCustody, SINK_NONCE } from './browser-sink-custody.ts'

export const PRG_ORIGIN = 'https://app-a.example.test'
export const PRG_VIEW = '/items/7'
const FORM = 'application/x-www-form-urlencoded'
export const SECRET_A = 'q8Zr4LwT1nVb6KsY'
export const SECRET_B = 'm3Hc9XeP7dJu2RfG'
const SESSION = { writer: 'sessWriter5Tq1Zk8', viewer: 'sessViewer2Wm7Bx4' } as const
export const SECRETS = [SECRET_A, SECRET_B, SESSION.writer, SESSION.viewer]

type Who = keyof typeof SESSION
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq' | 'origin'>

function custodyOf(who: Who): Raw['wireAuthCustody'] {
  const valueHmac = `hmac-${who}` as WireBindingHmac
  return {
    kind: 'projected',
    custody: {
      wireCredentialAtoms: [{ carrier: 'cookie', name: 'sid', valueHmac }],
      setCookieTransitions: [],
      livenessAblatedAtomHmac: null,
      hostPersonaBinding: { kind: 'persona', personaHandle: who, atomHmacs: [valueHmac] },
    },
  }
}

const load = (): Raw => ({
  method: 'GET',
  pathAndQuery: PRG_VIEW,
  requestHeaders: { cookie: `sid=${SESSION.viewer}`, accept: 'text/html' },
  wireAuthCustody: custodyOf('viewer'),
  status: 200,
  responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
  responseBody: '<!doctype html><html><body><main>page</main></body></html>',
})

export interface PrgWrite {
  readonly target?: string
  readonly location: string
  readonly contentType?: string
  readonly body?: string
}
const write = (w: PrgWrite): Raw => {
  const requestBody = w.body ?? `note=${SINK_NONCE}`
  return {
    method: 'POST',
    pathAndQuery: w.target ?? '/items',
    requestHeaders: {
      cookie: `sid=${SESSION.writer}`,
      'content-type': w.contentType ?? FORM,
      'content-length': String(Buffer.byteLength(requestBody)),
    },
    wireAuthCustody: custodyOf('writer'),
    requestBody,
    status: 302,
    responseHeaders: { Location: w.location, 'content-type': 'text/html' },
    responseBody: '',
  }
}

/** The viewer's clean twin, the writer's PRG write, the viewer's executing load. */
export function prgRound(w: PrgWrite): CausalProofRequest {
  const rows: readonly (readonly [string, Raw])[] = [
    ['twin-load', load()],
    ['write-load', write(w)],
    ['view-load', load()],
  ]
  return {
    family: 'browser_exec',
    delivery: 'authorized_stored_write',
    ledger: rows.map(([exchangeId, raw], i) => ({
      origin: PRG_ORIGIN,
      ...raw,
      exchangeId,
      seq: i + 1,
    })),
    write: 'write-load',
    probe: 'view-load',
    controlTwin: 'twin-load',
    sinkCustody: browserSinkCustody(PRG_ORIGIN, PRG_VIEW, {
      frameLoad: 'view-load',
      twinLoad: 'twin-load',
    }),
    premises: [],
  }
}
