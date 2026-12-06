import type { CaseTrigger } from "@secops/shared";
import { configuration } from "./configuration.ts";
import { exposure } from "./exposure.ts";
import { intelligence } from "./intelligence.ts";
import { traffic } from "./traffic.ts";
import type { SpecialistDefinition } from "./types.ts";

export type { SpecialistDefinition } from "./types.ts";

export const SPECIALISTS: readonly SpecialistDefinition[] = [traffic, configuration, intelligence, exposure];

export function specialistsFor(trigger: CaseTrigger): SpecialistDefinition[] {
	return SPECIALISTS.filter((s) => s.appliesTo(trigger));
}

export function specialistByName(name: string): SpecialistDefinition | undefined {
	return SPECIALISTS.find((s) => s.name === name);
}
