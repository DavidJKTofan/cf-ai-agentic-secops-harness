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

/** A JSON Schema without one keyword, wherever it appears. */
function omitKeyword(schema: unknown, keyword: string): unknown {
	if (Array.isArray(schema)) return schema.map((s) => omitKeyword(s, keyword));
	if (schema === null || typeof schema !== "object") return schema;
	return Object.fromEntries(
		Object.entries(schema)
			.filter(([key]) => key !== keyword)
			.map(([key, value]) => [key, omitKeyword(value, keyword)]),
	);
}

/**
 * JSON Schema for Workers AI JSON Mode (`response_format: { type: "json_schema" }`).
 * Without `propertyNames`, which zod emits for the key limit of `parameters`: models whose
 * structured output uses xgrammar (DeepSeek V4.1 Flash, for one) refuse the whole schema
 * over it. validate.ts parses with the zod schemas above, so the key limit still holds.
 */
export const SPECIALIST_JSON_SCHEMA = omitKeyword(z.toJSONSchema(SpecialistResponseSchema), "propertyNames") as Record<string, unknown>;
