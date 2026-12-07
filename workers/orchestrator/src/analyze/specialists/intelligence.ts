import type { SpecialistDefinition } from "./types.ts";

export const intelligence: SpecialistDefinition = {
	name: "intelligence",
	promptVersion: "intelligence-v2",
	sources: ["intel", "threat_events"],
	templates: [],
	appliesTo: (trigger) => trigger !== "expiry",
	instructions: `You are the intelligence specialist.
Summarize what IP, ASN and Threat Events context says about the top clients: hosting or
residential networks, known risk types, and actors or campaigns active in the window.
You never recommend a template; set recommended_template to null and parameters to {}.`,
};
