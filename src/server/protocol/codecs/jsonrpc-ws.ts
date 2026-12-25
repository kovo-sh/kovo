/** Live re-export shim: requests / op ids in `jsonrpc.ts`, frames / replies in `ws.ts` (liveShimUntil cprot-w3c-shim-delete). */
export { jsonRpcArgsDecodable, decodeJsonRpcRequest, jsonRpcCallMethods } from './jsonrpc.ts'
export {
  errorSignals,
  decodeJsonRpcResponse,
  isWebSocketRequest,
  joinWsFrameTexts,
  splitWsFrameText,
  wsTextFramesOf,
  encodeWsFramesJson,
  decodeWsRequest,
  wsJsonRpcArgsDecodable,
  decodeWsResponse,
} from './ws.ts'
export type { JsonRpcRequestFacts } from './ws.ts'
