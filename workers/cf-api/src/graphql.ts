// Fixed GraphQL Analytics queries. Only variables change, and the broker builds the
// variables itself from validated input, so no model or caller ever writes a query.
//
// Field names follow the GraphQL Analytics schema for firewallEventsAdaptiveGroups and
// httpRequestsAdaptiveGroups. If your plan lacks a field, the API returns an error and
// the collector records the source as not_checked with that error as the reason.
import { CLIENT_SIGNAL_GROUPS, SECURITY_EVENT_DIMENSIONS, SECURITY_EVENT_JOINT_GROUPS, SECURITY_EVENT_TOP_DETAILS, type ClientSignal } from "@secops/shared";

const EVENTS_FILTER = "filter: { datetime_geq: $start, datetime_leq: $end }";

/**
 * One request, several aliased groupings: the total with no dimensions (one row, the true
 * count), then the top values of each dimension on its own (the rule IDs with their
 * source, see SECURITY_EVENT_TOP_DETAILS). Grouping by all dimensions at once would return
 * only the top combinations, so their sum would undercount the total and skew every share.
 * The joint groupings follow, aliased `joint_<name>`: the top combinations of a few
 * dimensions together, so a template's parameters can be shown to occur in the same events.
 */
export const SECURITY_EVENTS_QUERY = `query SecurityEvents($zoneTag: string, $start: Time, $end: Time, $limit: uint64!) {
  viewer {
    zones(filter: { zoneTag: $zoneTag }) {
      total: firewallEventsAdaptiveGroups(limit: 1, ${EVENTS_FILTER}) {
        count
      }
${SECURITY_EVENT_DIMENSIONS.map(
	(d) => `      ${d}: firewallEventsAdaptiveGroups(limit: $limit, ${EVENTS_FILTER}, orderBy: [count_DESC]) {
        count
        dimensions {
          ${[d, ...(SECURITY_EVENT_TOP_DETAILS[d] ?? [])].join("\n          ")}
        }
      }`,
).join("\n")}
${Object.entries(SECURITY_EVENT_JOINT_GROUPS).map(
	([name, dims]) => `      joint_${name}: firewallEventsAdaptiveGroups(limit: $limit, ${EVENTS_FILTER}, orderBy: [count_DESC]) {
        count
        dimensions {
          ${dims.join("\n          ")}
        }
      }`,
).join("\n")}
    }
  }
}`;

/** End users only: no cache purges, health checks or Workers subrequests. */
const BASELINE_FILTER = 'filter: { datetime_geq: $start, datetime_leq: $end, requestSource: "eyeball" }';

/**
 * Same shape as SECURITY_EVENTS_QUERY: the total with no dimensions (one row, the true
 * request count), then the top (path, status) groups. On a busy zone the top groups cover
 * only part of the traffic, so their sum is not the total.
 */
export const TRAFFIC_BASELINE_QUERY = `query TrafficBaseline($zoneTag: string, $start: Time, $end: Time, $limit: uint64!) {
  viewer {
    zones(filter: { zoneTag: $zoneTag }) {
      total: httpRequestsAdaptiveGroups(limit: 1, ${BASELINE_FILTER}) {
        count
      }
      groups: httpRequestsAdaptiveGroups(limit: $limit, ${BASELINE_FILTER}, orderBy: [count_DESC]) {
        count
        dimensions {
          clientRequestPath
          edgeResponseStatus
        }
      }
    }
  }
}`;

/**
 * Which events each grouping of CLIENT_SIGNAL_GROUPS counts. A bot score of 0 means the
 * request was not scored, and an empty category means "not a verified bot".
 */
const SIGNAL_FILTERS: Record<string, string> = {
	lowScore: 'botScore_geq: 1, botScore_lt: 30, verifiedBotCategory: ""',
	verifiedBots: 'verifiedBotCategory_neq: ""',
	attackScore: 'wafAttackScoreClass: "attack"',
};

function clientSignalsQuery(signal: ClientSignal): string {
	const groups = Object.entries(CLIENT_SIGNAL_GROUPS[signal]).map(([name, dims]) => {
		const filter = `filter: { datetime_geq: $start, datetime_leq: $end, ${SIGNAL_FILTERS[name]} }`;
		return `      ${name}_total: firewallEventsAdaptiveGroups(limit: 1, ${filter}) {
        count
      }
      ${name}: firewallEventsAdaptiveGroups(limit: $limit, ${filter}, orderBy: [count_DESC]) {
        count
        dimensions {
          ${dims.join("\n          ")}
        }
      }`;
	});
	return `query ClientSignals($zoneTag: string, $start: Time, $end: Time, $limit: uint64!) {
  viewer {
    zones(filter: { zoneTag: $zoneTag }) {
      events: firewallEventsAdaptiveGroups(limit: 1, ${EVENTS_FILTER}) {
        count
      }
${groups.join("\n")}
    }
  }
}`;
}

/** One fixed query per signal: the API refuses a whole query over one field the zone has no access to. */
export const CLIENT_SIGNALS_QUERIES: Record<ClientSignal, string> = {
	bots: clientSignalsQuery("bots"),
	waf_attack: clientSignalsQuery("waf_attack"),
};

export const RULE_MATCHES_QUERY = `query RuleMatches($zoneTag: string, $ruleId: string, $start: Time, $end: Time, $limit: uint64!) {
  viewer {
    zones(filter: { zoneTag: $zoneTag }) {
      firewallEventsAdaptiveGroups(
        limit: $limit
        filter: { ruleId: $ruleId, datetime_geq: $start, datetime_leq: $end }
        orderBy: [count_DESC]
      ) {
        count
        dimensions {
          action
          clientAsn
          clientCountryName
          clientRequestPath
        }
      }
    }
  }
}`;

export const QUERY_NAMES = {
	[SECURITY_EVENTS_QUERY]: "firewallEventsAdaptiveGroups",
	[TRAFFIC_BASELINE_QUERY]: "httpRequestsAdaptiveGroups",
	[RULE_MATCHES_QUERY]: "firewallEventsAdaptiveGroups(ruleId)",
} as const;
