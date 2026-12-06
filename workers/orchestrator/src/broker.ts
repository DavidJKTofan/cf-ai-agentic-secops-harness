// Typed access to the broker over the CF_API service binding. The orchestrator never
// imports broker code: the shared BrokerRpc interface is the whole contract.
import type { BrokerRpc } from "@secops/shared";

export function broker(env: { CF_API: Fetcher }): BrokerRpc {
	return env.CF_API as unknown as BrokerRpc;
}
