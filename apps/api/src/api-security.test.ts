import assert from "node:assert/strict";
import test from "node:test";
import {
  apiSourceIdentityHash,
  normalizeObservedRoute,
  parseOpenApiSpec,
  validateApiRequest,
} from "./api-security.js";
import type { ProxyRouteApiSecurity } from "./proxy-config.js";

function settings(operations: readonly ProxyRouteApiSecurity["operations"][number][]): ProxyRouteApiSecurity {
  return {
    enabled: true,
    organizationId: "11111111-1111-4111-8111-111111111111",
    proxyApplicationId: "22222222-2222-4222-8222-222222222222",
    hostname: "api.example.test",
    mode: "ENFORCE",
    maxRequestBodyBytes: 65_536,
    invalidRequestThreshold: 10,
    invalidRequestWindowMs: 60_000,
    endpointRequestThreshold: 100,
    endpointWindowMs: 60_000,
    authFailureThreshold: 10,
    authFailureWindowMs: 60_000,
    expensivePathPrefixes: [],
    policyId: "33333333-3333-4333-8333-333333333333",
    policyVersion: 1,
    operations: [...operations],
  };
}

test("OpenAPI 3 imports expand local request-body references and reject external references", () => {
  const parsed = parseOpenApiSpec(JSON.stringify({
    openapi: "3.1.0",
    info: { title: "Test", version: "1" },
    paths: {
      "/items/{itemId}": {
        post: {
          parameters: [{
            name: "itemId",
            in: "path",
            required: true,
            schema: { type: "integer", minimum: 1 },
          }],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: { $ref: "#/components/schemas/Item" },
              },
            },
          },
          responses: { "204": { description: "Updated" } },
        },
      },
    },
    components: {
      schemas: {
        Item: {
          type: "object",
          required: ["name"],
          additionalProperties: false,
          properties: { name: { type: "string", minLength: 2 } },
        },
      },
    },
  }), "JSON");
  assert.equal(parsed.operations.length, 1);
  assert.deepEqual(parsed.operations[0]?.requestBodySchema?.required, ["name"]);
  const operationSettings = settings(parsed.operations);
  assert.equal(validateApiRequest(
    operationSettings,
    "POST",
    "/items/12",
    new URLSearchParams(),
    { "content-type": "application/json" },
    Buffer.from(JSON.stringify({ name: "widget" })),
  ).valid, true);
  assert.equal(validateApiRequest(
    operationSettings,
    "POST",
    "/items/0",
    new URLSearchParams(),
    { "content-type": "application/json" },
    Buffer.from(JSON.stringify({ name: "x", extra: true })),
  ).valid, false);
  assert.throws(() => parseOpenApiSpec(JSON.stringify({
    openapi: "3.0.3",
    info: { title: "Test", version: "1" },
    paths: { "/items": { get: { responses: { "200": { $ref: "https://example.invalid/schema" } } } } },
  }), "JSON"), /external reference/i);
});

test("OpenAPI import rejects invalid versions, oversized sources, and unresolved local references", () => {
  assert.throws(() => parseOpenApiSpec("x".repeat(2_000_001), "JSON"), /2 MB/);
  assert.throws(() => parseOpenApiSpec(JSON.stringify({
    openapi: "2.0",
    info: { title: "Test", version: "1" },
    paths: { "/items": { get: { responses: {} } } },
  }), "JSON"), /OpenAPI 3.x/);
  assert.throws(() => parseOpenApiSpec(JSON.stringify({
    openapi: "3.0.3",
    info: { title: "Test", version: "1" },
    paths: {
      "/items": {
        get: {
          responses: {
            "200": { description: "OK", content: { "application/json": { schema: { $ref: "#/components/schemas/Missing" } } } },
          },
        },
      },
    },
  }), "JSON"), /Unresolved local OpenAPI reference/);
});

test("header and cookie parameters enforce enum, numeric bounds, and string constraints", () => {
  const operation: ProxyRouteApiSecurity["operations"][number] = {
    method: "GET",
    path: "/parameters",
    parameters: [
      {
        name: "x-count",
        in: "header",
        required: true,
        schema: { type: "integer", minimum: 1, maximum: 3, enum: [1, 2, 3] },
      },
      {
        name: "limit",
        in: "cookie",
        required: true,
        schema: { type: "integer", minimum: 1, maximum: 3, enum: [1, 2, 3] },
      },
      {
        name: "mode",
        in: "cookie",
        required: true,
        schema: {
          type: "string",
          enum: ["safe", "strict"],
          minLength: 4,
          maxLength: 6,
          pattern: "^(safe|strict)$",
        },
      },
    ],
    requestContentTypes: [],
    requestBodyRequired: false,
    requestBodySchema: null,
  };
  const validate = (headers: Record<string, string>) => validateApiRequest(
    settings([operation]),
    "GET",
    "/parameters",
    new URLSearchParams(),
    headers,
    undefined,
  );

  assert.equal(validate({ "x-count": "2", cookie: "limit=3; mode=safe" }).valid, true);
  for (const headerCount of ["0", "4", "9"]) {
    assert.equal(validate({ "x-count": headerCount, cookie: "limit=2; mode=safe" }).valid, false);
  }
  for (const cookieLimit of ["0", "4", "9"]) {
    assert.equal(validate({ "x-count": "2", cookie: `limit=${cookieLimit}; mode=safe` }).valid, false);
  }
  for (const cookieMode of ["s", "toolong", "unsafe"]) {
    assert.equal(validate({ "x-count": "2", cookie: `limit=2; mode=${cookieMode}` }).valid, false);
  }
});

test("prototype-pollution keys are rejected at any depth", () => {
  const operation: ProxyRouteApiSecurity["operations"][number] = {
    method: "POST",
    path: "/items",
    parameters: [],
    requestContentTypes: ["application/json"],
    requestBodyRequired: true,
    requestBodySchema: {
      type: "object",
      required: ["name"],
      additionalProperties: false,
      properties: { name: { type: "string" } },
    },
  };
  const validate = (body: string) => validateApiRequest(
    settings([operation]),
    "POST",
    "/items",
    new URLSearchParams(),
    { "content-type": "application/json" },
    Buffer.from(body),
  );
  assert.equal(validate('{"name":"x","__proto__":{"polluted":true}}').reason, "dangerous_body_property");
  assert.equal(validate('{"name":"x","constructor":{"prototype":{"polluted":true}}}').reason, "dangerous_body_property");
  assert.equal(validate('{"name":"x"}').valid, true);
  assert.equal(({} as Record<string, unknown>).polluted, undefined);
});

test("deeply nested bodies are rejected by the depth bound", () => {
  const operation: ProxyRouteApiSecurity["operations"][number] = {
    method: "POST",
    path: "/items",
    parameters: [],
    requestContentTypes: ["application/json"],
    requestBodyRequired: true,
    requestBodySchema: { type: "object", properties: { a: { type: "object" } } },
  };
  let deep = '"x"';
  for (let index = 0; index < 25; index += 1) deep = `{"a":${deep}}`;
  const result = validateApiRequest(
    settings([operation]),
    "POST",
    "/items",
    new URLSearchParams(),
    { "content-type": "application/json" },
    Buffer.from(deep),
  );
  assert.equal(result.valid, false);
});

test("source identity hashes normalize mapped and IPv6 textual forms", () => {
  const secret = "s".repeat(32);
  assert.equal(apiSourceIdentityHash("::ffff:192.0.2.1", secret), apiSourceIdentityHash("192.0.2.1", secret));
  assert.equal(apiSourceIdentityHash("2001:DB8::1", secret), apiSourceIdentityHash("2001:db8::1", secret));
  assert.notEqual(apiSourceIdentityHash("192.0.2.1", secret), apiSourceIdentityHash("192.0.2.2", secret));
  assert.equal(apiSourceIdentityHash("not-an-ip", secret).length, 64);
});

test("observed routes parameterize identifiers without retaining query values", () => {
  assert.equal(normalizeObservedRoute("/v1/items/12345?token=secret"), "/v1/items/{id}");
  assert.equal(normalizeObservedRoute("/v1/items/550e8400-e29b-41d4-a716-446655440000"), "/v1/items/{id}");
});
