// Calls an RPC stub through a real Promise. Vitest's `expect(p).rejects` on the
// RpcPromise a stub returns leaves a rejection unhandled; awaiting it through a
// native Promise does not. Every test talks to the Worker under test through this.
export function rpc<T extends object>(stub: unknown): T {
	return new Proxy({} as T, {
		get(_target, method: string | symbol) {
			return (...args: unknown[]) =>
				Promise.resolve().then(() => (stub as Record<string | symbol, (...a: unknown[]) => unknown>)[method]!(...args));
		},
	});
}
