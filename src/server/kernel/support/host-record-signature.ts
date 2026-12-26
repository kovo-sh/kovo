/**
 * The kernel's entry to the host-record HMAC: every k2+ verifier signs and checks a transcript record through this module.
 * The implementation sits in core because the host fact log, a layer below, signs with the same function.
 */
export {
  sha256Hex,
  signHostRecord,
  verifyHostRecordSignature,
} from '../../core/receipts/host-record-hmac.ts'
