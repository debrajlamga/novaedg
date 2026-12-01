import {
  getProxyRouteOrigins,
  getProxyRouteRoutingSettings,
  type ProxyOriginRouteConfiguration,
  type ProxyRouteConfiguration,
} from "./proxy-config.js";

export type RuntimeOriginHealthStatus =
  | "UNKNOWN"
  | "HEALTHY"
  | "DEGRADED"
  | "UNHEALTHY"
  | "DISABLED";

export interface RuntimeOriginHealth {
  readonly originKey: string;
  readonly enabled: boolean;
  readonly removed: boolean;
  readonly monitoringEnabled: boolean;
  readonly healthStatus: RuntimeOriginHealthStatus;
  readonly lastCheckAt: string | null;
}

export interface OriginSelectionState {
  readonly roundRobinCursors: Map<string, number>;
  readonly priorityCursors: Map<string, Map<number, number>>;
  readonly weightedCurrent: Map<string, Map<string, number>>;
}

export function createOriginSelectionState(): OriginSelectionState {
  return {
    roundRobinCursors: new Map(),
    priorityCursors: new Map(),
    weightedCurrent: new Map(),
  };
}

export function proxyOriginRoutingKey(
  origin: ProxyOriginRouteConfiguration,
): string {
  return origin.originId ??
    `${origin.originProtocol}|${origin.originHostname}|${origin.originPort}|${origin.originBasePath}`;
}

function isTrafficEligible(
  route: ProxyRouteConfiguration,
  origin: ProxyOriginRouteConfiguration,
  health: RuntimeOriginHealth | undefined,
  now: number,
): boolean {
  if (!origin.enabled || (health && (!health.enabled || health.removed))) {
    return false;
  }
  const settings = getProxyRouteRoutingSettings(route);
  if (!settings.healthAwareRouting) return true;
  if (!health || !health.monitoringEnabled || health.healthStatus === "DISABLED") {
    return false;
  }
  if (health.healthStatus === "UNHEALTHY") return false;
  if (health.healthStatus === "UNKNOWN") return settings.allowUnknownOrigins;

  const checkedAt = health.lastCheckAt === null
    ? Number.NaN
    : Date.parse(health.lastCheckAt);
  const ageMs = now - checkedAt;
  const isFresh = Number.isFinite(ageMs) &&
    ageMs >= 0 &&
    ageMs <= settings.healthMaxStalenessMs;
  if (!isFresh && settings.staleHealthPolicy === "EXCLUDE") return false;
  return health.healthStatus === "HEALTHY" ||
    (health.healthStatus === "DEGRADED" && settings.allowDegradedOrigins);
}

function sortedOrigins(
  route: ProxyRouteConfiguration,
  healthByKey: ReadonlyMap<string, RuntimeOriginHealth>,
  now: number,
  excludedOriginKeys: ReadonlySet<string>,
): ProxyOriginRouteConfiguration[] {
  return getProxyRouteOrigins(route)
    .filter((origin) => {
      const key = proxyOriginRoutingKey(origin);
      return !excludedOriginKeys.has(key) &&
        isTrafficEligible(route, origin, healthByKey.get(key), now);
    })
    .sort((left, right) =>
      left.priority - right.priority ||
      proxyOriginRoutingKey(left).localeCompare(proxyOriginRoutingKey(right)),
    );
}

function rotate<T>(items: readonly T[], start: number): T[] {
  if (items.length < 2) return [...items];
  const offset = start % items.length;
  return [...items.slice(offset), ...items.slice(0, offset)];
}

function smoothWeightedPick(
  origins: readonly ProxyOriginRouteConfiguration[],
  currentWeights: Map<string, number>,
): ProxyOriginRouteConfiguration | undefined {
  if (origins.length === 0) return undefined;
  let totalWeight = 0;
  let selected: ProxyOriginRouteConfiguration | undefined;
  let selectedWeight = Number.NEGATIVE_INFINITY;
  for (const origin of origins) {
    const key = proxyOriginRoutingKey(origin);
    const weight = (currentWeights.get(key) ?? 0) + origin.weight;
    currentWeights.set(key, weight);
    totalWeight += origin.weight;
    if (weight > selectedWeight) {
      selected = origin;
      selectedWeight = weight;
    }
  }
  if (selected) {
    const key = proxyOriginRoutingKey(selected);
    currentWeights.set(key, (currentWeights.get(key) ?? 0) - totalWeight);
  }
  return selected;
}

export function selectOriginCandidates(
  route: ProxyRouteConfiguration,
  healthByKey: ReadonlyMap<string, RuntimeOriginHealth>,
  state: OriginSelectionState,
  now = Date.now(),
  excludedOriginKeys: ReadonlySet<string> = new Set(),
): readonly ProxyOriginRouteConfiguration[] {
  const origins = sortedOrigins(route, healthByKey, now, excludedOriginKeys);
  if (origins.length < 2) return origins;
  const stateKey = route.hostname;
  const settings = getProxyRouteRoutingSettings(route);

  if (settings.loadBalancingPolicy === "ROUND_ROBIN") {
    const cursor = state.roundRobinCursors.get(stateKey) ?? 0;
    state.roundRobinCursors.set(stateKey, (cursor + 1) % origins.length);
    return rotate(origins, cursor);
  }

  if (settings.loadBalancingPolicy === "PRIORITY") {
    const cursors = state.priorityCursors.get(stateKey) ?? new Map<number, number>();
    const grouped = new Map<number, ProxyOriginRouteConfiguration[]>();
    for (const origin of origins) {
      const group = grouped.get(origin.priority) ?? [];
      group.push(origin);
      grouped.set(origin.priority, group);
    }
    const ordered: ProxyOriginRouteConfiguration[] = [];
    for (const priority of [...grouped.keys()].sort((left, right) => left - right)) {
      const group = grouped.get(priority) ?? [];
      const cursor = cursors.get(priority) ?? 0;
      ordered.push(...rotate(group, cursor));
      cursors.set(priority, (cursor + 1) % Math.max(group.length, 1));
    }
    state.priorityCursors.set(stateKey, cursors);
    return ordered;
  }

  const activeKeys = new Set(origins.map(proxyOriginRoutingKey));
  const currentWeights = state.weightedCurrent.get(stateKey) ?? new Map<string, number>();
  for (const key of currentWeights.keys()) {
    if (!activeKeys.has(key)) currentWeights.delete(key);
  }
  const first = smoothWeightedPick(origins, currentWeights);
  if (!first) return [];
  state.weightedCurrent.set(stateKey, currentWeights);

  const remaining = origins.filter(
    (origin) => proxyOriginRoutingKey(origin) !== proxyOriginRoutingKey(first),
  );
  const simulatedWeights = new Map(currentWeights);
  const fallback: ProxyOriginRouteConfiguration[] = [];
  while (remaining.length > 0) {
    const next = smoothWeightedPick(remaining, simulatedWeights);
    if (!next) break;
    fallback.push(next);
    remaining.splice(
      remaining.findIndex(
        (origin) => proxyOriginRoutingKey(origin) === proxyOriginRoutingKey(next),
      ),
      1,
    );
  }
  return [first, ...fallback];
}

export function selectEligibleOriginCount(
  route: ProxyRouteConfiguration,
  healthByKey: ReadonlyMap<string, RuntimeOriginHealth>,
  now = Date.now(),
): number {
  return sortedOrigins(route, healthByKey, now, new Set()).length;
}
