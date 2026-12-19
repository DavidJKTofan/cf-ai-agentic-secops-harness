// Plain-English labels and badges for statuses, outcomes, classifications and triggers, so
// an engineer reads "Waiting for your decision" instead of an enum value. The raw value
// stays visible next to the label (as a title) for search and for the glossary.
import {
	AWAITING_DECISION,
	CLAIM_DOUBT_BELOW,
	type CaseOutcome,
	type CaseStatus,
	type CaseTrigger,
	type ClaimCheck,
	type Classification,
	type EvidenceStatus,
	type Proposal,
} from "@secops/shared";
import { html, type SafeHtml } from "./html.ts";

export type Tone = "good" | "warn" | "bad" | "info" | "neutral";

export const STATUS_LABELS: Record<CaseStatus, string> = {
	open: "Opened",
	collecting: "Collecting evidence",
	analyzing: "Analyzing",
	awaiting_approval: "Waiting for a decision",
	logging: "Observing in Log",
	awaiting_next_stage: "Waiting for Block or roll back",
	blocking: "Blocking",
	closed: "Closed",
};

/** Statuses in which the Workflow is working right now (not waiting for a person, not closed). */
export const WORKING: readonly CaseStatus[] = ["open", "collecting", "analyzing", "blocking"];

export const isWorking = (s: CaseStatus) => WORKING.includes(s);
export const isAwaitingDecision = (s: CaseStatus) => AWAITING_DECISION.includes(s);

export function statusBadge(status: CaseStatus): SafeHtml {
	if (isWorking(status)) return html`<span class="badge info" title="${status}"><span class="spinner" aria-hidden="true"></span>${STATUS_LABELS[status]}</span>`;
	if (status === "logging") return html`<span class="badge info" title="${status}"><span class="pulse" aria-hidden="true"></span>${STATUS_LABELS[status]}</span>`;
	if (isAwaitingDecision(status)) return html`<span class="badge warn" title="${status}">${STATUS_LABELS[status]}</span>`;
	return html`<span class="badge" title="${status}">${STATUS_LABELS[status]}</span>`;
}

export const OUTCOME_LABELS: Record<CaseOutcome, { label: string; tone: Tone }> = {
	report_only: { label: "Report only", tone: "info" },
	insufficient_evidence: { label: "Insufficient evidence", tone: "neutral" },
	no_action: { label: "No action proposed", tone: "neutral" },
	proposal_invalid: { label: "Proposal invalid", tone: "warn" },
	not_approved: { label: "Not approved", tone: "neutral" },
	logging_only: { label: "Rule in Log", tone: "warn" },
	block: { label: "Rule blocking", tone: "good" },
	rollback: { label: "Rule rolled back", tone: "neutral" },
	deploy_failed: { label: "Deploy failed", tone: "bad" },
	error: { label: "Harness error", tone: "bad" },
};

export function outcomeBadge(outcome: CaseOutcome | null): SafeHtml {
	if (!outcome) return html`<span class="muted">–</span>`;
	const o = OUTCOME_LABELS[outcome];
	return html`<span class="badge ${o.tone === "neutral" ? "" : o.tone}" title="${outcome}">${o.label}</span>`;
}

export const CLASSIFICATION_LABELS: Record<Classification, { label: string; tone: Tone }> = {
	exploit_attempt: { label: "Exploit attempt", tone: "bad" },
	credential_attack: { label: "Credential attack", tone: "bad" },
	api_abuse: { label: "API abuse", tone: "bad" },
	automated_scanning: { label: "Automated scanning", tone: "warn" },
	false_positive: { label: "False positive", tone: "info" },
	benign_automation: { label: "Benign automation", tone: "good" },
	insufficient_evidence: { label: "Insufficient evidence", tone: "neutral" },
};

export function classificationBadge(c: Classification | null | undefined): SafeHtml {
	if (!c) return html`<span class="muted">–</span>`;
	const l = CLASSIFICATION_LABELS[c];
	return html`<span class="badge ${l.tone === "neutral" ? "outline" : l.tone}" title="${c}">${l.label}</span>`;
}

export const TRIGGER_LABELS: Record<CaseTrigger, string> = {
	alert: "Alert",
	zero_wire: "Zero Wire",
	schedule: "Weekly review",
	threat_events: "Threat Events",
	expiry: "Rule expiry",
};

export const EVIDENCE_STATUS: Record<EvidenceStatus, { label: string; tone: Tone }> = {
	match: { label: "match", tone: "good" },
	no_match: { label: "no match", tone: "neutral" },
	absence_supported: { label: "absence supported", tone: "info" },
	not_checked: { label: "not checked", tone: "warn" },
};

export function evidenceBadge(status: EvidenceStatus): SafeHtml {
	const s = EVIDENCE_STATUS[status];
	return html`<span class="${`badge ${s.tone === "neutral" ? "" : s.tone}`}" title="${status}">${s.label}</span>`;
}

/** A claim the claim check doubts: the only result of it the UI points out. */
export function isDoubtful(claim: { check?: ClaimCheck }): boolean {
	const p = claim.check?.supported;
	return typeof p === "number" && p < CLAIM_DOUBT_BELOW;
}

/** "3m ago", "2h ago", "4d ago", from the render time. */
export function ago(iso: string | null | undefined, now = Date.now()): string {
	if (!iso) return "";
	const ms = now - Date.parse(iso);
	if (!Number.isFinite(ms)) return "";
	if (ms < 0) return "just now";
	const s = Math.floor(ms / 1000);
	if (s < 60) return `${s}s ago`;
	const m = Math.floor(s / 60);
	if (m < 60) return `${m}m ago`;
	const h = Math.floor(m / 60);
	if (h < 48) return `${h}h ago`;
	return `${Math.floor(h / 24)}d ago`;
}

/** "42s", "3m 05s", "1h 02m", between two ISO times. */
export function duration(fromIso: string, toIso: string): string {
	const ms = Date.parse(toIso) - Date.parse(fromIso);
	if (!Number.isFinite(ms) || ms < 0) return "";
	const s = Math.round(ms / 1000);
	if (s < 60) return `${s}s`;
	const m = Math.floor(s / 60);
	if (m < 60) return `${m}m ${String(s % 60).padStart(2, "0")}s`;
	return `${Math.floor(m / 60)}h ${String(m % 60).padStart(2, "0")}m`;
}

/**
 * What a promotion switches the rule to: "Managed Challenge" for T2's bot score signal,
 * "Block" otherwise. Read from the exact request, which is what the approver signs.
 */
export function promotionTarget(p: Pick<Proposal, "body">): "Block" | "Managed Challenge" {
	try {
		return (JSON.parse(p.body) as { action?: unknown }).action === "managed_challenge" ? "Managed Challenge" : "Block";
	} catch {
		return "Block";
	}
}
