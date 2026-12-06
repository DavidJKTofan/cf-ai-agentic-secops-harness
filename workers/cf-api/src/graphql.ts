// Fixed GraphQL Analytics queries. Only variables change, and the broker builds the
// variables itself from validated input, so no model or caller ever writes a query.
//
// Field names follow the GraphQL Analytics schema for firewallEventsAdaptiveGroups and
// httpRequestsAdaptiveGroups. If your plan lacks a field, the API returns an error and
// the collector records the source as not_checked with that error as the reason.

export const SECURITY_EVENTS_QUERY = `query SecurityEvents($zoneTag: string, $start: Time, $end: Time, $limit: uint64!) {
  viewer {
    zones(filter: { zoneTag: $zoneTag }) {
      firewallEventsAdaptiveGroups(
        limit: $limit
        filter: { datetime_geq: $start, datetime_leq: $end }
        orderBy: [count_DESC]
      ) {
        count
        dimensions {
          action
          source
          ruleId
          clientIP
          clientAsn
          clientCountryName
          clientRequestHTTPHost
          clientRequestPath
          ja4
        }
      }
    }
  }
}`;

export const TRAFFIC_BASELINE_QUERY = `query TrafficBaseline($zoneTag: string, $start: Time, $end: Time, $limit: uint64!) {
  viewer {
    zones(filter: { zoneTag: $zoneTag }) {
      httpRequestsAdaptiveGroups(
        limit: $limit
        filter: { datetime_geq: $start, datetime_leq: $end, requestSource: "eyeball" }
        orderBy: [count_DESC]
      ) {
        count
        dimensions {
          clientRequestPath
          edgeResponseStatus
        }
      }
    }
  }
}`;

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
