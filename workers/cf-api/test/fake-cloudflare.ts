// A small in-memory stand-in for the Rulesets and GraphQL APIs, served through MSW.
// It enforces what the real API would and what the harness promises:
// reads use the read token, writes use the write token, dry runs persist nothing,
// and PUT or DELETE are recorded as violations.
import { http, HttpResponse, type JsonBodyType } from "msw";
import { TEST_BINDINGS } from "./bindings.ts";

const API = "https://api.cloudflare.com/client/v4";

export interface FakeRule {
	id: string;
	ref?: string;
	description?: string;
	action: string;
	expression?: string;
	enabled?: boolean;
	[key: string]: unknown;
}

export interface FakeRuleset {
	id: string;
	version: string;
	phase: string;
	rules: FakeRule[];
}

export interface RecordedWrite {
	method: string;
	path: string;
	dryRun: boolean;
	body: string;
	token: string | null;
}

let counter = 0;
const nextId = () => (++counter).toString(16).padStart(32, "c");

export class FakeCloudflare {
	readonly rulesets = new Map<string, FakeRuleset>();
	readonly writes: RecordedWrite[] = [];
	readonly violations: string[] = [];
	readonly graphqlCalls: Array<{ query: string; variables: Record<string, unknown> }> = [];
	/** Respond to the next write attempts with this status instead of handling them. */
	failWrites: { status: number; errors: Array<{ code: number; message: string }> } | null = null;
	/** Make dry runs answer with the ruleset, as if the dry_run flag had been ignored. */
	dryRunReturnsResult = false;
	graphqlResponse: JsonBodyType = { data: { viewer: { zones: [{ firewallEventsAdaptiveGroups: [] }] } }, errors: null };

	addRuleset(zoneId: string, phase: string, ruleset: Partial<FakeRuleset> & { id: string }): FakeRuleset {
		const full: FakeRuleset = { version: "7", rules: [], phase, ...ruleset };
		this.rulesets.set(`${zoneId}:${phase}`, full);
		return full;
	}

	/** Writes that actually changed something (not dry runs). */
	get persistedWrites(): RecordedWrite[] {
		return this.writes.filter((w) => !w.dryRun);
	}

	private byId(zoneId: string, rulesetId: string): FakeRuleset | undefined {
		return [...this.rulesets.entries()].find(([k, r]) => k.startsWith(`${zoneId}:`) && r.id === rulesetId)?.[1];
	}

	private bump(ruleset: FakeRuleset): void {
		ruleset.version = String(Number(ruleset.version) + 1);
	}

	handlers() {
		type IncomingRequest = { url: string; method: string; headers: { get(name: string): string | null }; text(): Promise<string> };
		const token = (request: IncomingRequest) => request.headers.get("authorization")?.replace(/^Bearer /, "") ?? null;
		const unauthorized = () =>
			HttpResponse.json({ success: false, errors: [{ code: 10000, message: "Authentication error" }] }, { status: 403 });

		const write = async (request: IncomingRequest, zoneId: string, rulesetId: string, ruleId?: string) => {
			const url = new URL(request.url);
			const dryRun = url.searchParams.get("dry_run") === "true";
			const body = await request.text();
			this.writes.push({ method: request.method, path: url.pathname, dryRun, body, token: token(request) });
			if (token(request) !== TEST_BINDINGS.CF_WRITE_TOKEN) return unauthorized();
			if (this.failWrites) return HttpResponse.json({ success: false, errors: this.failWrites.errors }, { status: this.failWrites.status });

			const ruleset = this.byId(zoneId, rulesetId);
			if (!ruleset) return HttpResponse.json({ success: false, errors: [{ code: 10003, message: "not found" }] }, { status: 404 });
			const rule = JSON.parse(body) as FakeRule;
			if (ruleId && !ruleset.rules.some((r) => r.id === ruleId)) {
				return HttpResponse.json({ success: false, errors: [{ code: 10003, message: "rule not found" }] }, { status: 404 });
			}
			if (dryRun) return HttpResponse.json({ success: true, errors: [], messages: [], result: this.dryRunReturnsResult ? structuredClone(ruleset) : null });

			if (ruleId) {
				ruleset.rules = ruleset.rules.map((r) => (r.id === ruleId ? { ...rule, id: ruleId } : r));
			} else {
				const { position: _position, ...stored } = rule;
				ruleset.rules.push({ ...stored, id: nextId() });
			}
			this.bump(ruleset);
			return HttpResponse.json({ success: true, errors: [], messages: [], result: ruleset });
		};

		return [
			http.get(`${API}/zones/:zoneId/rulesets/phases/:phase/entrypoint`, ({ request, params }) => {
				if (token(request) !== TEST_BINDINGS.CF_READ_TOKEN) return unauthorized();
				const ruleset = this.rulesets.get(`${params.zoneId}:${params.phase}`);
				if (!ruleset) return HttpResponse.json({ success: false, errors: [{ code: 10003, message: "not found" }] }, { status: 404 });
				return HttpResponse.json({ success: true, errors: [], messages: [], result: structuredClone(ruleset) });
			}),
			http.post(`${API}/zones/:zoneId/rulesets/:rulesetId/rules`, ({ request, params }) =>
				write(request, String(params.zoneId), String(params.rulesetId)),
			),
			http.patch(`${API}/zones/:zoneId/rulesets/:rulesetId/rules/:ruleId`, ({ request, params }) =>
				write(request, String(params.zoneId), String(params.rulesetId), String(params.ruleId)),
			),
			http.put(`${API}/*`, ({ request }) => {
				this.violations.push(`PUT ${new URL(request.url).pathname}`);
				return HttpResponse.json({ success: false }, { status: 500 });
			}),
			http.delete(`${API}/*`, ({ request }) => {
				this.violations.push(`DELETE ${new URL(request.url).pathname}`);
				return HttpResponse.json({ success: false }, { status: 500 });
			}),
			http.post(`${API}/graphql`, async ({ request }) => {
				if (token(request) !== TEST_BINDINGS.CF_READ_TOKEN) return unauthorized();
				this.graphqlCalls.push((await request.json()) as { query: string; variables: Record<string, unknown> });
				return HttpResponse.json(this.graphqlResponse);
			}),
		];
	}
}
