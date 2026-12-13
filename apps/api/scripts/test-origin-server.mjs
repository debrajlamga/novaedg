import { createServer } from "node:http";
import process from "node:process";

const port = Number(process.env.TEST_ORIGIN_PORT);
const slowDelayMs = Number(process.env.TEST_ORIGIN_SLOW_DELAY_MS ?? "2500");
const largeBytes = Number(process.env.TEST_ORIGIN_LARGE_BYTES ?? "32768");
if (!Number.isInteger(port) || port < 1 || port > 65_535) {
  throw new Error("TEST_ORIGIN_PORT is invalid");
}
if (!Number.isInteger(slowDelayMs) || slowDelayMs < 100 || slowDelayMs > 30_000) {
  throw new Error("TEST_ORIGIN_SLOW_DELAY_MS is invalid");
}
if (!Number.isInteger(largeBytes) || largeBytes < 1_024 || largeBytes > 1_048_576) {
  throw new Error("TEST_ORIGIN_LARGE_BYTES is invalid");
}

const hits = new Map();

function count(pathname) {
  hits.set(pathname, (hits.get(pathname) ?? 0) + 1);
}

function sendText(response, statusCode, body, extraHeaders = {}) {
  response.writeHead(statusCode, {
    "content-type": "text/plain; charset=utf-8",
    "content-length": String(Buffer.byteLength(body)),
    "cache-control": "public, max-age=60",
    date: new Date().toUTCString(),
    ...extraHeaders,
  });
  response.end(body);
}

const server = createServer((request, response) => {
  const url = new URL(request.url ?? "/", "http://origin.invalid");
  const pathname = url.pathname;

  if (pathname === "/__stats") {
    response.writeHead(200, { "content-type": "application/json" });
    response.end(JSON.stringify({ hits: Object.fromEntries(hits) }));
    return;
  }
  if (pathname === "/__reset" && request.method === "POST") {
    hits.clear();
    response.writeHead(204);
    response.end();
    return;
  }

  count(pathname);

  if (pathname.startsWith("/item/")) {
    const id = pathname.slice("/item/".length);
    sendText(response, 200, `origin:item:${id}`);
    return;
  }
  if (pathname.startsWith("/vary/")) {
    const id = pathname.slice("/vary/".length);
    const language = String(request.headers["accept-language"] ?? "en").toLowerCase().startsWith("fr")
      ? "fr"
      : "en";
    sendText(response, 200, `origin:vary:${language}:${id}`, { vary: "Accept-Language" });
    return;
  }
  if (pathname.startsWith("/large/")) {
    const id = pathname.slice("/large/".length);
    sendText(response, 200, `${id}:`.padEnd(largeBytes, "x"));
    return;
  }
  if (pathname.startsWith("/slow/")) {
    const id = pathname.slice("/slow/".length);
    const body = `origin:slow:${id}`;
    response.writeHead(200, {
      "content-type": "text/plain; charset=utf-8",
      "content-length": String(Buffer.byteLength(body)),
      "cache-control": "public, max-age=60",
      date: new Date().toUTCString(),
    });
    if (request.method === "HEAD") {
      response.end();
      return;
    }
    const split = Math.max(1, Math.floor(body.length / 2));
    response.write(body.slice(0, split));
    const timer = setTimeout(() => response.end(body.slice(split)), slowDelayMs);
    response.once("close", () => clearTimeout(timer));
    return;
  }
  if (pathname.startsWith("/status/")) {
    const statusCode = Number(pathname.slice("/status/".length));
    if (Number.isInteger(statusCode) && statusCode >= 200 && statusCode <= 599) {
      sendText(response, statusCode, `origin:status:${statusCode}`);
      return;
    }
  }
  sendText(response, 404, "origin:not-found");
});

server.listen(port, "127.0.0.1", () => {
  process.stdout.write(`test-origin listening on 127.0.0.1:${port}\n`);
});

function shutdown() {
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 3_000).unref();
}
process.once("SIGTERM", shutdown);
process.once("SIGINT", shutdown);
