import type { CaseTrigger, EvidenceSource, TemplateId } from "@secops/shared";

export interface SpecialistDefinition {
	name: string;
	/** Bump when the prompt changes, so stored analyses can be compared across versions. */
	promptVersion: string;
	/** Evidence sources this specialist reads. It sees nothing else. */
	sources: readonly EvidenceSource[];
	/** Templates it may recommend; anything else is rejected by validation. */
	templates: readonly TemplateId[];
	appliesTo(trigger: CaseTrigger): boolean;
	instructions: string;
}
