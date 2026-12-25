/** Re-export shim: the multiplexed-envelope readers live in `protocol/wire-outcome-control.ts`. */
export {
  envelopeCarriesErrors,
  multiplexedEnvelopeHasPartialData,
  multiplexedEnvelopeServesNoData,
} from '../../protocol/wire-outcome-control.ts'
