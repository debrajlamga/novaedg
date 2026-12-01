import assert from "node:assert/strict";
import test from "node:test";
import { digestToken } from "./security.js";
import {
  createDomainVerificationToken,
  createVerificationInstructions,
  isPublicIpAddress,
  verifyDnsChallenge,
  verifyHttpChallenge,
} from "./domain-verification.js";

class FakeResolver {
  constructor(
    private readonly answers: {
      readonly txt?: string[][];
      readonly cname?: string[];
      readonly ipv4?: string[];
      readonly ipv6?: string[];
    },
  ) {}

  setServers(_servers: readonly string[]): void {}
  async resolveTxt(_domain: string): Promise<string[][]> {
    return this.answers.txt ?? [];
  }
  async resolveCname(_domain: string): Promise<string[]> {
    return this.answers.cname ?? [];
  }
  async resolve4(_domain: string): Promise<string[]> {
    if (!this.answers.ipv4?.length) {
      throw Object.assign(new Error("No data"), { code: "ENODATA" });
    }
    return [...this.answers.ipv4];
  }
  async resolve6(_domain: string): Promise<string[]> {
    if (!this.answers.ipv6?.length) {
      throw Object.assign(new Error("No data"), { code: "ENODATA" });
    }
    return [...this.answers.ipv6];
  }
  cancel(): void {}
}

test("verification tokens are cryptographically random and 256 bits", () => {
  const first = createDomainVerificationToken();
  const second = createDomainVerificationToken();
  assert.match(first, /^[a-f0-9]{64}$/);
  assert.notEqual(first, second);
});

test("DNS TXT verification hashes joined character strings without exposing tokens", async () => {
  const token = "random-challenge-token";
  const verified = await verifyDnsChallenge(
    "TXT",
    "example.com",
    digestToken(token),
    ["127.0.0.1"],
    100,
    () => new FakeResolver({ txt: [["random-", "challenge-", "token"]] }),
  );
  assert.equal(verified, true);
  const mismatch = await verifyDnsChallenge(
    "TXT",
    "example.com",
    digestToken(token),
    ["127.0.0.1"],
    100,
    () => new FakeResolver({ txt: [["wrong"]] }),
  );
  assert.equal(mismatch, false);
});

test("CNAME verification compares the challenge hash target", async () => {
  const tokenHash = digestToken("random-challenge-token");
  const result = await verifyDnsChallenge(
    "CNAME",
    "example.com",
    tokenHash,
    ["127.0.0.1"],
    100,
    () => new FakeResolver({
      cname: [
        `${tokenHash.slice(0, 32)}.${tokenHash.slice(32)}.example.com.`,
      ],
    }),
  );
  assert.equal(result, true);
});

test("HTTP challenge refuses private and metadata addresses before connecting", async () => {
  let requestCount = 0;
  for (const address of ["127.0.0.1", "169.254.169.254", "::1", "fc00::1"]) {
    assert.equal(isPublicIpAddress(address), false);
  }
  const result = await verifyHttpChallenge(
    "example.com",
    digestToken("challenge"),
    ["127.0.0.1"],
    100,
    () => new FakeResolver({ ipv4: ["169.254.169.254"] }),
    async () => {
      requestCount += 1;
      return Buffer.from("challenge");
    },
  );
  assert.equal(result, false);
  assert.equal(requestCount, 0);
});

test("HTTP verification pins a public DNS answer and checks the exact response body", async () => {
  const token = "http-body-token";
  let connectedAddress = "";
  const verified = await verifyHttpChallenge(
    "example.com",
    digestToken(token),
    ["127.0.0.1"],
    100,
    () => new FakeResolver({ ipv4: ["93.184.216.34"] }),
    async (address, domain, _timeoutMs) => {
      connectedAddress = `${address.address}:${domain}`;
      return Buffer.from(token);
    },
  );
  assert.equal(verified, true);
  assert.equal(connectedAddress, "93.184.216.34:example.com");

  const instructions = createVerificationInstructions(
    "HTTP",
    "example.com",
    digestToken(token),
    token,
  );
  assert.equal(instructions.httpPath, "/.well-known/novaedge-domain-verification");
  assert.equal(instructions.responseBody, token);
});

test("DNS TXT verification requires independent resolver agreement", async () => {
  const token = "public-two-resolver-token";
  const tokenHash = digestToken(token);
  let calls = 0;
  const verified = await verifyDnsChallenge(
    "TXT",
    "example.com",
    tokenHash,
    ["9.9.9.9", "1.1.1.1"],
    100,
    () => {
      calls += 1;
      return new FakeResolver({ txt: [[token]] });
    },
  );
  assert.equal(calls, 2);
  assert.equal(verified, true);

  calls = 0;
  const mismatched = await verifyDnsChallenge(
    "TXT",
    "example.com",
    tokenHash,
    ["9.9.9.9", "1.1.1.1"],
    100,
    () => {
      calls += 1;
      return new FakeResolver({
        txt: calls === 1 ? [[token]] : [["wrong-token"]],
      });
    },
  );
  assert.equal(mismatched, false);
});

test("HTTP verification rejects DNS answer changes and private rebound answers", async () => {
  let resolution = 0;
  const changed = await verifyHttpChallenge(
    "example.com",
    digestToken("challenge"),
    ["127.0.0.1"],
    100,
    () => {
      resolution += 1;
      return resolution === 1
        ? new FakeResolver({ ipv4: ["93.184.216.34"] })
        : new FakeResolver({ ipv4: ["169.254.169.254"] });
    },
  );
  assert.equal(changed, false);
});

test("IPv6 private, loopback and metadata ranges are rejected", () => {
  for (const address of [
    "::1",
    "::ffff:127.0.0.1",
    "fe80::1",
    "fc00::1",
    "2001:db8::1",
  ]) {
    assert.equal(isPublicIpAddress(address), false);
  }
  assert.equal(isPublicIpAddress("93.184.216.34"), true);
});

test("HTTP and HTTPS challenge checks receive distinct transports", async () => {
  for (const protocol of ["HTTP", "HTTPS"] as const) {
    let observedProtocol: "HTTP" | "HTTPS" | null = null;
    const verified = await verifyHttpChallenge(
      "example.com",
      digestToken("challenge"),
      ["127.0.0.1"],
      100,
      () => new FakeResolver({ ipv4: ["93.184.216.34"] }),
      async (_address, _domain, _timeoutMs, requestProtocol) => {
        observedProtocol = requestProtocol ?? "HTTPS";
        return Buffer.from("challenge");
      },
      protocol,
    );
    assert.equal(verified, true);
    assert.equal(observedProtocol, protocol);
  }
});
