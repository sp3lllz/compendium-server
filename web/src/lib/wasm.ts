import init, { Session, NewVault } from '../wasm/compendium_wasm.js';

let ready: Promise<unknown> | null = null;
export function loadWasm() {
  return (ready ??= init());
}
export { Session, NewVault };
