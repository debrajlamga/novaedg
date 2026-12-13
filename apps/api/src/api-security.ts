import { createHash, createHmac } from "node:crypto";
import { parse } from "yaml";
import type { IncomingHttpHeaders } from "node:http";
import type { ProxyRouteApiSecurity } from "./proxy-config.js";
import { normalizeFirewallNetwork } from "./firewall-ip.js";

export interface ApiOperation {
  readonly method: "GET"|"POST"|"PUT"|"PATCH"|"DELETE"|"HEAD"|"OPTIONS";
  readonly path: string;
  readonly parameters: {
    readonly name: string;
    readonly in: "path"|"query"|"header"|"cookie";
    readonly required: boolean;
    readonly schema?: Readonly<Record<string, unknown>> | undefined;
  }[];
  readonly requestContentTypes: string[];
  readonly requestBodyRequired: boolean;
  readonly requestBodySchema: Readonly<Record<string, unknown>> | null;
  readonly responses?: Readonly<Record<string, unknown>> | undefined;
}

function safeSchemaPattern(pattern: string): boolean {
  return pattern.length <= 128 &&
    !/\\[1-9]|\(\?|\([^)]*[+*{][^)]*\)[+*{]/.test(pattern);
}

function validateParameterValue(
  value: string,
  schema: Readonly<Record<string, unknown>> | undefined,
): "invalid_value"|"invalid_schema_pattern"|null {
  if (!schema) return null;
  if (Array.isArray(schema.enum) && !schema.enum.map(String).includes(value)) {
    return "invalid_value";
  }
  if (schema.type === "string") {
    if (typeof schema.minLength === "number" && value.length < schema.minLength ||
        typeof schema.maxLength === "number" && value.length > schema.maxLength) {
      return "invalid_value";
    }
    if (typeof schema.pattern === "string") {
      if (!safeSchemaPattern(schema.pattern)) return "invalid_schema_pattern";
      try {
        if (!new RegExp(schema.pattern).test(value)) return "invalid_value";
      } catch {
        return "invalid_schema_pattern";
      }
    }
  } else if (schema.type === "integer" || schema.type === "number") {
    if (schema.type === "integer" && !/^-?\d+$/.test(value) || value.trim() === "") {
      return "invalid_value";
    }
    const number = Number(value);
    if (!Number.isFinite(number)) return "invalid_value";
    if (schema.type === "integer" && !Number.isInteger(number)) return "invalid_value";
    if (typeof schema.minimum === "number" && number < schema.minimum ||
        typeof schema.maximum === "number" && number > schema.maximum) {
      return "invalid_value";
    }
  }
  return null;
}

export function normalizeObservedRoute(pathname: string): string {
  return pathname.split(/[?#]/, 1)[0]!
    .split("/")
    .map((segment) => {
      if (!segment) return "";
      if (/^[0-9]+$/.test(segment)) return "{id}";
      if (/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(segment)) return "{id}";
      if (/^[0-9a-f]{16,}$/i.test(segment)) return "{id}";
      return segment.length <= 128 ? segment : "{dynamic}";
    })
    .join("/")
    .slice(0, 2048);
}

export function parseOpenApiSpec(source: string, format: "JSON"|"YAML"): {
  readonly document: Record<string, unknown>;
  readonly operations: readonly ApiOperation[];
  readonly hash: string;
} {
  if (Buffer.byteLength(source, "utf8") > 2_000_000) {
    throw new Error("OpenAPI specification exceeds the 2 MB import limit");
  }
  let document: unknown;
  try {
    document = format === "JSON"
      ? JSON.parse(source)
      : parse(source, { maxAliasCount: 20 });
  } catch (error) {
    throw new Error(`OpenAPI parsing failed: ${error instanceof Error ? error.message : "invalid specification"}`);
  }
  if (!document || typeof document !== "object" || Array.isArray(document)) {
    throw new Error("OpenAPI specification must be a JSON/YAML object");
  }
  const root = document as Record<string, unknown>;
  if (typeof root.openapi !== "string" || !/^3\./.test(root.openapi)) {
    throw new Error("Only OpenAPI 3.x specifications are supported");
  }
  if (!root.info || typeof root.info !== "object" || Array.isArray(root.info)) {
    throw new Error("OpenAPI info object is required");
  }
  if (!root.paths || typeof root.paths !== "object" || Array.isArray(root.paths)) {
    throw new Error("OpenAPI paths object is required");
  }
  validateOpenApiReferences(root);

  const methods = new Set(["get","post","put","patch","delete","head","options"]);
  const operations: ApiOperation[] = [];
  for (const [path, rawPathItemValue] of Object.entries(root.paths as Record<string, unknown>)) {
    const rawPathItem = expandLocalReferences(root, rawPathItemValue);
    if (!path.startsWith("/") || !rawPathItem || typeof rawPathItem !== "object" || Array.isArray(rawPathItem)) {
      throw new Error(`Invalid OpenAPI path entry: ${path}`);
    }
    const pathItem = rawPathItem as Record<string, unknown>;
    for (const [methodName, rawOperation] of Object.entries(pathItem)) {
      if (!methods.has(methodName.toLowerCase()) || !rawOperation || typeof rawOperation !== "object" || Array.isArray(rawOperation)) {
        continue;
      }
      const expandedOperation = expandLocalReferences(root, rawOperation);
      if (!expandedOperation || typeof expandedOperation !== "object" || Array.isArray(expandedOperation)) {
        throw new Error(`Invalid OpenAPI operation: ${methodName} ${path}`);
      }
      const operation = expandedOperation as Record<string, unknown>;
      const parameters: ApiOperation["parameters"] = [
        ...(Array.isArray(pathItem.parameters) ? pathItem.parameters : []),
        ...(Array.isArray(operation.parameters) ? operation.parameters : []),
      ].flatMap<ApiOperation["parameters"][number]>((raw) => {
        const expandedParameter = expandLocalReferences(root, raw);
        if (!expandedParameter || typeof expandedParameter !== "object" || Array.isArray(expandedParameter)) return [];
        const parameter = expandedParameter as Record<string, unknown>;
        if (typeof parameter.name !== "string" || !["path","query","header","cookie"].includes(String(parameter.in))) return [];
        const parameterSchema = parameter.schema;
        const schema = parameterSchema && typeof parameterSchema === "object" && !Array.isArray(parameterSchema)
          ? parameterSchema as Record<string, unknown>
          : null;
        const parameterValue: ApiOperation["parameters"][number] = {
          name: parameter.name,
          in: parameter.in as "path"|"query"|"header"|"cookie",
          required: parameter.in === "path" ? true : Boolean(parameter.required),
          ...(schema !== null
            ? { schema: schema as Readonly<Record<string, unknown>> }
            : {}),
        };
        return [parameterValue];
      });
      const requestBody = operation.requestBody && typeof operation.requestBody === "object"
        ? operation.requestBody as Record<string, unknown>
        : null;
      const content = requestBody?.content && typeof requestBody.content === "object"
        ? requestBody.content as Record<string, unknown>
        : {};
      const requestContentTypes = Object.keys(content).slice(0, 20);
      let requestBodySchema: Record<string, unknown> | null = null;
      for (const mediaType of Object.values(content)) {
        if (mediaType && typeof mediaType === "object" && "schema" in mediaType &&
            mediaType.schema && typeof mediaType.schema === "object" && !Array.isArray(mediaType.schema)) {
          requestBodySchema = mediaType.schema as Record<string, unknown>;
          break;
        }
      }
      operations.push({
        method: methodName.toUpperCase() as ApiOperation["method"],
        path,
        parameters,
        requestContentTypes,
        requestBodyRequired: Boolean(requestBody?.required),
        requestBodySchema,
        ...(operation.responses && typeof operation.responses === "object"
          ? { responses: operation.responses as Record<string, unknown> }
          : {}),
      });
    }
  }
  if (operations.length === 0) throw new Error("OpenAPI specification contains no operations");
  if (operations.length > 1000) throw new Error("OpenAPI specification exceeds 1000 operations");
  let canonical: string;
  try {
    canonical = JSON.stringify(root);
  } catch {
    throw new Error("OpenAPI specification contains recursive YAML aliases");
  }
  return { document: root, operations, hash: createHash("sha256").update(canonical).digest("hex") };
}

function resolveLocalReference(root: unknown, reference: string): unknown {
  if (!reference.startsWith("#/")) return undefined;
  return reference.slice(2).split("/").reduce<unknown>((current, token) => {
    if (!current || typeof current !== "object") return undefined;
    return (current as Record<string, unknown>)[token.replace(/~1/g,"/").replace(/~0/g,"~")];
  }, root);
}

function expandLocalReferences(
  root: Record<string, unknown>,
  value: unknown,
  activeReferences = new Set<string>(),
  depth = 0,
): unknown {
  if (depth > 32) throw new Error("OpenAPI reference expansion exceeds the maximum depth");
  if (Array.isArray(value)) {
    return value.map((item) => expandLocalReferences(root, item, activeReferences, depth + 1));
  }
  if (!value || typeof value !== "object") return value;
  const record = value as Record<string, unknown>;
  if (typeof record.$ref === "string") {
    const reference = record.$ref;
    if (activeReferences.has(reference)) throw new Error(`Cyclic local OpenAPI reference: ${reference.slice(0, 80)}`);
    const target = resolveLocalReference(root, reference);
    if (target === undefined) throw new Error(`Unresolved local OpenAPI reference: ${reference.slice(0, 80)}`);
    const nested = new Set(activeReferences).add(reference);
    const expandedTarget = expandLocalReferences(root, target, nested, depth + 1);
    if (!expandedTarget || typeof expandedTarget !== "object" || Array.isArray(expandedTarget)) {
      throw new Error(`OpenAPI reference does not resolve to an object: ${reference.slice(0, 80)}`);
    }
    const siblings = Object.fromEntries(Object.entries(record).filter(([key]) => key !== "$ref"));
    return { ...(expandedTarget as Record<string, unknown>), ...expandLocalReferences(root, siblings, activeReferences, depth + 1) as Record<string, unknown> };
  }
  return Object.fromEntries(
    Object.entries(record).map(([key, child]) => [
      key,
      expandLocalReferences(root, child, activeReferences, depth + 1),
    ]),
  );
}

export function validateOpenApiReferences(document: Record<string, unknown>): void {
  let visited = 0;
  const walk = (value: unknown, depth = 0) => {
    visited += 1;
    if (visited > 100_000 || depth > 64) throw new Error("OpenAPI document exceeds structural validation limits");
    if (Array.isArray(value)) { for (const item of value) walk(item, depth + 1); return; }
    if (!value || typeof value !== "object") return;
    for (const [key, child] of Object.entries(value as Record<string, unknown>)) {
      if (key === "pattern" && typeof child === "string" && !safeSchemaPattern(child)) {
        throw new Error("OpenAPI schema pattern exceeds safe regular-expression limits");
      }
      if (key === "$ref") {
        if (typeof child !== "string") throw new Error("OpenAPI $ref must be a string");
        if (!child.startsWith("#/")) throw new Error(`Unsupported external reference: ${child.slice(0,80)}`);
        if (resolveLocalReference(document, child) === undefined) throw new Error(`Unresolved local OpenAPI reference: ${child}`);
      } else walk(child, depth + 1);
    }
  };
  walk(document);
}

function escapeRegex(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export function matchApiPath(pattern: string, pathname: string): boolean {
  const regex = pattern
    .split("/")
    .map((segment) => segment.startsWith("{") && segment.endsWith("}") ? "[^/]+" : escapeRegex(segment))
    .join("/");
  return new RegExp(`^${regex}$`).test(pathname);
}

export interface ApiValidationResult {
  readonly valid: boolean;
  readonly reason: string | null;
  readonly operation: ApiOperation | null;
}

export function findApiOperation(
  settings: ProxyRouteApiSecurity,
  method: string,
  pathname: string,
): ApiOperation | null {
  return settings.operations.find((candidate) =>
    candidate.method === method && matchApiPath(candidate.path, pathname),
  ) ?? null;
}

const dangerousBodyKeys = new Set(["__proto__", "constructor", "prototype"]);

function validateJsonValue(
  schema: Readonly<Record<string, unknown>>,
  value: unknown,
  depth = 0,
): string | null {
  if (depth > 16) return "schema_too_deep";
  if (value && typeof value === "object") {
    const keys = Array.isArray(value) ? [] : Object.keys(value);
    for (const key of keys) {
      if (dangerousBodyKeys.has(key)) return "dangerous_body_property";
    }
    if (depth > 0) {
      const nested = Array.isArray(value) ? value : Object.values(value);
      for (const child of nested) {
        if (child && typeof child === "object") {
          const childError = validateJsonValue({}, child, depth + 1);
          if (childError) return childError;
        }
      }
    }
  }
  const type = schema.type;
  if (type === "object") {
    if (!value || typeof value !== "object" || Array.isArray(value)) return "invalid_body_type";
    const object = value as Record<string, unknown>;
    if (Object.keys(object).length > 5_000) return "body_object_too_large";
    if (typeof schema.minProperties === "number" && Object.keys(object).length < schema.minProperties) {
      return "body_object_too_small";
    }
    if (typeof schema.maxProperties === "number" && Object.keys(object).length > schema.maxProperties) {
      return "body_object_too_large";
    }
    const required = Array.isArray(schema.required) ? schema.required : [];
    for (const name of required) {
      if (typeof name === "string" && !(name in object)) return `missing_body_${name}`;
    }
    const properties = schema.properties && typeof schema.properties === "object"
      ? schema.properties as Record<string, unknown>
      : {};
    for (const [name, propertySchema] of Object.entries(properties)) {
      if (!(name in object) || !propertySchema || typeof propertySchema !== "object" || Array.isArray(propertySchema)) continue;
      const error = validateJsonValue(propertySchema as Record<string, unknown>, object[name], depth + 1);
      if (error) return `invalid_body_${name}`;
    }
    if (schema.additionalProperties === false && Object.keys(object).some((name) => !(name in properties))) {
      return "unexpected_body_property";
    }
  } else if (type === "array") {
    if (!Array.isArray(value)) return "invalid_body_type";
    if (typeof schema.minItems === "number" && value.length < schema.minItems) return "body_array_too_short";
    if (value.length > 5_000 || typeof schema.maxItems === "number" && value.length > schema.maxItems) return "body_array_too_large";
    if (schema.items && typeof schema.items === "object" && !Array.isArray(schema.items)) {
      for (const item of value) {
        const error = validateJsonValue(schema.items as Record<string, unknown>, item, depth + 1);
        if (error) return "invalid_body_array_item";
      }
    }
  } else if (type === "string") {
    if (typeof value !== "string") return "invalid_body_type";
    if (typeof schema.minLength === "number" && value.length < schema.minLength) return "body_string_too_short";
    if (typeof schema.maxLength === "number" && value.length > schema.maxLength) return "body_string_too_long";
    if (typeof schema.pattern === "string" && safeSchemaPattern(schema.pattern)) {
      try {
        if (!new RegExp(schema.pattern).test(value)) return "body_string_pattern_mismatch";
      } catch {
        return "invalid_schema_pattern";
      }
    }
  } else if (type === "integer") {
    if (typeof value !== "number" || !Number.isInteger(value)) return "invalid_body_type";
  } else if (type === "number") {
    if (typeof value !== "number" || !Number.isFinite(value)) return "invalid_body_type";
  } else if (type === "boolean") {
    if (typeof value !== "boolean") return "invalid_body_type";
  }
  if (Array.isArray(schema.enum) && !schema.enum.some((item) => JSON.stringify(item) === JSON.stringify(value))) {
    return "body_value_not_allowed";
  }
  if (typeof value === "number") {
    if (typeof schema.minimum === "number" && value < schema.minimum) return "body_number_below_minimum";
    if (typeof schema.maximum === "number" && value > schema.maximum) return "body_number_above_maximum";
  }
  return null;
}

export function validateApiRequest(
  settings: ProxyRouteApiSecurity,
  method: string,
  pathname: string,
  query: URLSearchParams,
  headers: IncomingHttpHeaders,
  body: Buffer | undefined,
): ApiValidationResult {
  const operation = findApiOperation(settings, method, pathname);
  if (!operation) return { valid: false, reason: "unexpected_method_or_path", operation: null };
  const pathValues = new Map<string, string>();
  const patternSegments = operation.path.split("/");
  const pathSegments = pathname.split("/");
  for (let index = 0; index < patternSegments.length; index += 1) {
    const segment = patternSegments[index]!;
    if (segment.startsWith("{") && segment.endsWith("}")) {
      try {
        pathValues.set(segment.slice(1, -1), decodeURIComponent(pathSegments[index] ?? ""));
      } catch {
        return { valid: false, reason: "invalid_path_encoding", operation };
      }
    }
  }
  for (const parameter of operation.parameters) {
    if (parameter.in === "query" || parameter.in === "path") {
      const value = parameter.in === "query" ? query.get(parameter.name) : pathValues.get(parameter.name) ?? null;
      if (parameter.required && (value === null || value === "")) {
        return { valid: false, reason: `missing_${parameter.in}_${parameter.name}`, operation };
      }
      if (value !== null) {
        const parameterError = validateParameterValue(value, parameter.schema);
        if (parameterError) {
          return {
            valid: false,
            reason: parameterError === "invalid_schema_pattern"
              ? parameterError
              : `invalid_${parameter.in}_${parameter.name}`,
            operation,
          };
        }
      }
    } else if (parameter.in === "header" || parameter.in === "cookie") {
      const raw = parameter.in === "header"
        ? headers[parameter.name.toLowerCase()]
        : String(headers.cookie ?? "").split(";").map((part) => part.trim())
          .find((part) => part.startsWith(`${parameter.name}=`))?.slice(parameter.name.length + 1);
      const value = Array.isArray(raw) ? raw[0] : raw;
      if (parameter.required && (value === undefined || value === "")) {
        return { valid: false, reason: `missing_${parameter.in}_${parameter.name}`, operation };
      }
      if (typeof value === "string") {
        const parameterError = validateParameterValue(value, parameter.schema);
        if (parameterError) {
          return {
            valid: false,
            reason: parameterError === "invalid_schema_pattern"
              ? parameterError
              : `invalid_${parameter.in}_${parameter.name}`,
            operation,
          };
        }
      }
    }
  }
  if (operation.requestContentTypes.length > 0) {
    const contentType = String(headers["content-type"] ?? "").split(";",1)[0]!.trim().toLowerCase();
    const bodyPresent = Boolean(body?.length) || operation.requestBodyRequired;
    if (bodyPresent && !contentType) {
      return { valid: false, reason: "missing_content_type", operation };
    }
    if (contentType && !operation.requestContentTypes.some((type) =>
      type === "*/*" || type === contentType || (type.endsWith("/*") && contentType.startsWith(type.slice(0,-1))),
    )) {
      return { valid: false, reason: "unsupported_content_type", operation };
    }
  }
  if (operation.requestBodyRequired) {
    if (!body || body.length === 0) return { valid: false, reason: "missing_request_body", operation };
  }
  if (body && body.length > settings.maxRequestBodyBytes) {
    return { valid: false, reason: "request_body_too_large", operation };
  }
  if (body && body.length > 0 && operation.requestContentTypes.some((type) => type.includes("json"))) {
    let json: unknown;
    try { json = JSON.parse(body.toString("utf8")); }
    catch { return { valid: false, reason: "malformed_json_body", operation }; }
    const schema = operation.requestBodySchema;
    if (schema) {
      const reason = validateJsonValue(schema, json);
      if (reason) return { valid: false, reason, operation };
    }
  }
  return { valid: true, reason: null, operation };
}

export function apiSourceIdentityHash(sourceIp: string, secret: string): string {
  let normalized = sourceIp;
  try {
    normalized = normalizeFirewallNetwork(sourceIp).value;
  } catch {
    normalized = sourceIp.trim().toLowerCase();
  }
  return createHmac("sha256", secret)
    .update("novaedge:api-security:source:v1\0")
    .update(normalized)
    .digest("hex");
}
