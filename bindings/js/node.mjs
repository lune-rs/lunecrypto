// Node entry of `lunecrypto` (D62): the wasm-bindgen `nodejs` build (CommonJS, in its own
// package scope) behind an ES module, so Node and browsers use the same call sequence:
//   import init, * as lc from 'lunecrypto'; await init();
export * from './dist/node/lunecrypto_wasm.js';

/** The nodejs build is initialised when it loads; this keeps `await init()` portable. */
export default async function init() {}

/** Same as `init`, for callers that use the synchronous form. */
export function initSync() {}
