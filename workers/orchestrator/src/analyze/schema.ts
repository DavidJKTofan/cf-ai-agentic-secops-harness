// The specialist output contract, defined once with zod. The JSON Schema sent to the
// model (JSON Mode) and the parser used by validate.ts come from the same definition.
import { CLASSIFICATIONS, TEMPLATE_IDS } from "@secops/shared";
import { z } from "zod";

export const ClaimSchema = z
	.object({
		text: z.string().min(1).max(500),
		assertion: z.enum(["present", "absent"]),
		evidence_ids: z.array(z.string().max(64)).max(10),
		confidence: z.enum(["low", "medium", "high"]),
	})
	.strict();

/** What the model is asked to produce. */
export const SpecialistResponseSchema = z
	.object({
		claims: z.array(ClaimSchema).max(10),
		classification: z.enum(CLASSIFICATIONS),
		recommended_template: z.enum(TEMPLATE_IDS).nullable(),
		parameters: z.record(z.string().max(64), z.string().max(200)),
	})
	.strict();

/**
 * What validate.ts parses first: the same top level, with claims left loose so one bad
 * claim is dropped on its own instead of rejecting the whole output.
 */
export const SpecialistEnvelopeSchema = SpecialistResponseSchema.extend({
	claims: z.array(z.unknown()).max(20),
});

/** JSON Schema for Workers AI JSON Mode (`response_format: { type: "json_schema" }`). */
export const SPECIALIST_JSON_SCHEMA = z.toJSONSchema(SpecialistResponseSchema);
