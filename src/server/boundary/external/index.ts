/**
 * Public surface of `boundary/external` (Lane 2 Phase-2): external-HTTPS-ready verification adapters that
 * let Kovo confirm file-boundary, uploaded browser-execution, and outbound callback findings on real
 * external staging/production targets without a local Docker filesystem sentinel.
 *
 * Layer contract: `boundary` may import only `shared`, `core`, `boundary` (and `protocol`, which is part
 * of `core`). Nothing here imports `engine`, `verify`, `orchestration`, or `app`; every adapter returns
 * structured evidence and leaves the verdict to the untouched confirmation kernel.
 */
export {
  buildExternalStaticTraversalWitness,
  runExternalStaticTraversalProbe,
  type ExternalHttpObservation,
  type ExternalHttpRecord,
  type ExternalStaticTraversalProbe,
  type ExternalStaticTraversalWitness,
  type ExternalTraversalFetch,
  type ExternalTraversalIndicator,
  type ExternalTraversalRoundRecord,
  type ExternalWireExchangeRecord,
} from './in-band-static-traversal.ts'
export {
  collectUploadBrowserExecWitness,
  runUploadBrowserExecRound,
  type UploadBrowserExecRoundInput,
  type UploadBrowserExecRoundRecord,
  type UploadBrowserExecWitness,
  type UploadExecReasonCode,
} from './upload-browser-exec.ts'
export {
  correlateExternalCanaryReceipts,
  mintExternalCanaryRound,
  resolveExternalCanaryBrokerConfig,
  type ExternalCanaryBrokerConfig,
  type ExternalCanaryBrokerStatus,
  type ExternalCanaryConfigReason,
  type ExternalCanaryCorrelation,
  type ExternalCanaryReceipt,
  type ExternalCanaryReceiptReasonCode,
  type ExternalCanaryRound,
  type ExternalCanaryRoundVerdict,
} from './external-canary-broker.ts'
