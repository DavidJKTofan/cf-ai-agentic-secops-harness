// Typed access to the orchestrator over the CASES service binding. The gateway never
// imports orchestrator code: the shared CasesRpc interface is the whole contract.
import type { CasesRpc } from "@secops/shared";

export function cases(env: { CASES: Fetcher }): CasesRpc {
	return env.CASES as unknown as CasesRpc;
}
