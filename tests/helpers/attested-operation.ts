/**
 * The host-attested probe facts a real verdict carries for the operation it judged, for tests that build a verdict by hand.
 * `op` is spelled `METHOD /path[?dispatch][#protocol-op]`.
 */
import type {
  ProofDecisiveProbe,
  ProofScriptOutcome,
} from '../../src/server/core/ports/kovo-scan-runtime.ts'

function partsOf(op: string) {
  const [, method = '', path = '', dispatch = '', protocolOp = null] =
    /^(\S+) ([^?#]+)(\?[^#]*)?(?:#(.+))?$/.exec(op) ?? []
  return { method: method.toUpperCase(), path, dispatch, protocolOp }
}

type ConfirmedOn = Pick<
  ProofScriptOutcome,
  'pathTemplate' | 'probeMethod' | 'probeDispatch' | 'probeProtocolOp'
> & { readonly confirmed: true; readonly receiptId: string }

/** A confirmation whose receipt's probe the host recorded on `op`. */
export function confirmedOn(op: string, receiptId = 'rc-1'): ConfirmedOn {
  const { method, path, dispatch, protocolOp } = partsOf(op)
  return {
    ...{ confirmed: true, receiptId, pathTemplate: path },
    ...{ probeMethod: method, probeDispatch: dispatch, probeProtocolOp: protocolOp },
  }
}

/** The decisive probe of a rejection, tagged by the host on `op` as `persona`. */
export function decisiveOn(
  op: string,
  persona = 'bob',
): { decisive: { probe: ProofDecisiveProbe } } {
  const { method, path, dispatch, protocolOp } = partsOf(op)
  return {
    decisive: {
      probe: {
        ...{ probeMethod: method, wireRoute: path, dispatch, protocolOp, persona },
        ...{ probeAnchor: 'tagged', accessDecision: 'observed' },
      },
    },
  }
}
