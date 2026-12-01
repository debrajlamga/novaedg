import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import dgram from "node:dgram";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import net from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import dnsPacket, { type RecordType } from "dns-packet";
import { DNSSEC_OK } from "dns-packet";
import {
  AuthoritativeDnsServer,
  AuthoritativeZoneManager,
  planZoneTransfer,
  type AuthoritativeZone,
} from "./authoritative-dns.js";
import {
  buildNsec,
  dnskeyDsDigest,
  generateDnssecKeyPair,
  signRrset,
} from "./dnssec.js";

const zone: AuthoritativeZone = {
  id: "00000000-0000-4000-8000-000000000001",
  organizationId: "00000000-0000-4000-8000-000000000002",
  domain: "example.test",
  defaultTtl: 3600,
  version: 1,
  serial: 2026112701,
  sourceHash: "a".repeat(64),
  dnssecEnabled: false,
  signedSourceHash: null,
  soa: {
    mname: "ns1.example.test",
    rname: "hostmaster.example.test",
    serial: 2026112701,
    refresh: 7200,
    retry: 3600,
    expire: 1209600,
    minimum: 300,
    ttl: 3600,
  },
  dnssecKeys: [],
  dnssecSignatures: [],
  dnssecNsecs: [],
  records: [
    { name: "@", type: "A", content: "192.0.2.10", ttl: 300, priority: 0, weight: 0, port: 0, caaFlags: 0, caaTag: "" },
    { name: "v6", type: "AAAA", content: "2001:db8::10", ttl: 300, priority: 0, weight: 0, port: 0, caaFlags: 0, caaTag: "" },
    { name: "@", type: "MX", content: "mail.example.test", ttl: 300, priority: 10, weight: 0, port: 0, caaFlags: 0, caaTag: "" },
    { name: "@", type: "TXT", content: "novaedge authoritative local", ttl: 300, priority: 0, weight: 0, port: 0, caaFlags: 0, caaTag: "" },
    { name: "@", type: "NS", content: "ns1.example.test", ttl: 3600, priority: 0, weight: 0, port: 0, caaFlags: 0, caaTag: "" },
    { name: "@", type: "CAA", content: "letsencrypt.org", ttl: 300, priority: 0, weight: 0, port: 0, caaFlags: 0, caaTag: "issue" },
    { name: "_sip._tcp", type: "SRV", content: "sip.example.test", ttl: 300, priority: 10, weight: 5, port: 5060, caaFlags: 0, caaTag: "" },
    { name: "4", type: "PTR", content: "host.example.test", ttl: 300, priority: 0, weight: 0, port: 0, caaFlags: 0, caaTag: "" },
  ],
};

function createManager(): AuthoritativeZoneManager {
  const manager = new AuthoritativeZoneManager({} as never);
  manager.loadSnapshot([zone]);
  return manager;
}

function createSignedManager(): {
  readonly manager: AuthoritativeZoneManager;
  readonly ksk: ReturnType<typeof generateDnssecKeyPair>;
  readonly zsk: ReturnType<typeof generateDnssecKeyPair>;
} {
  const masterKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
  const ksk = generateDnssecKeyPair("KSK", masterKey, zone.domain);
  const zsk = generateDnssecKeyPair("ZSK", masterKey, zone.domain);
  const inception = new Date(Date.now() - 60_000);
  const expiration = new Date(Date.now() + 3_600_000);
  const dnskeyRecords = [
    {
      type: "DNSKEY",
      content: ksk.public.publicKeyBase64,
      priority: 0,
      weight: 0,
      port: 0,
      caaFlags: ksk.public.flags,
      caaTag: "",
    },
    {
      type: "DNSKEY",
      content: zsk.public.publicKeyBase64,
      priority: 0,
      weight: 0,
      port: 0,
      caaFlags: zsk.public.flags,
      caaTag: "",
    },
  ];
  const nsec = buildNsec(zone.domain, zone.domain, [
    "A",
    "CAA",
    "DNSKEY",
    "MX",
    "NS",
    "NSEC",
    "RRSIG",
    "SOA",
    "TXT",
  ]);
  const records = [{
    type: "A",
    content: "192.0.2.10",
    priority: 0,
    weight: 0,
    port: 0,
    caaFlags: 0,
    caaTag: "",
  }];
  const signatures = [
    signRrset(
      zone.domain,
      "A",
      300,
      records,
      zsk.privatePem,
      zsk.public,
      zone.domain,
      inception,
      expiration,
    ),
    signRrset(
      zone.domain,
      "DNSKEY",
      zone.defaultTtl,
      dnskeyRecords,
      ksk.privatePem,
      ksk.public,
      zone.domain,
      inception,
      expiration,
    ),
    signRrset(
      zone.domain,
      "SOA",
      zone.soa!.ttl,
      [{
        type: "SOA",
        content: "",
        priority: 0,
        weight: 0,
        port: 0,
        caaFlags: 0,
        caaTag: "",
        mname: zone.soa!.mname,
        rname: zone.soa!.rname,
        serial: zone.soa!.serial,
        refresh: zone.soa!.refresh,
        retry: zone.soa!.retry,
        expire: zone.soa!.expire,
        minimum: zone.soa!.minimum,
      }],
      zsk.privatePem,
      zsk.public,
      zone.domain,
      inception,
      expiration,
    ),
    signRrset(
      zone.domain,
      "NSEC",
      zone.defaultTtl,
      [{
        type: "NSEC",
        content: "",
        priority: 0,
        weight: 0,
        port: 0,
        caaFlags: 0,
        caaTag: "",
        nextDomain: nsec.nextDomain,
        rrtypes: nsec.rrtypes,
      }],
      zsk.privatePem,
      zsk.public,
      zone.domain,
      inception,
      expiration,
    ),
  ];
  const manager = new AuthoritativeZoneManager({} as never);
  manager.loadSnapshot([{
    ...zone,
    records: [zone.records[0]!],
    dnssecEnabled: true,
    signedSourceHash: zone.sourceHash,
    dnssecKeys: [
      {
        flags: ksk.public.flags,
        keyTag: ksk.public.keyTag,
        algorithm: ksk.public.algorithm,
        publicKey: ksk.public.publicKey,
      },
      {
        flags: zsk.public.flags,
        keyTag: zsk.public.keyTag,
        algorithm: zsk.public.algorithm,
        publicKey: zsk.public.publicKey,
      },
    ],
    dnssecSignatures: signatures.map((signature) => ({
      ...signature,
      signature: signature.signature,
    })),
    dnssecNsecs: [nsec],
  }]);
  return { manager, ksk, zsk };
}

function dnssecQuery(
  name: string,
  type: RecordType,
  doBit = true,
): Buffer {
  return dnsPacket.encode({
    type: "query",
    id: 713,
    flags: 0,
    questions: [{ type, name, class: "IN" }],
    additionals: [{
      type: "OPT",
      name: ".",
      udpPayloadSize: 1232,
      extendedRcode: 0,
      ednsVersion: 0,
      flags: doBit ? DNSSEC_OK : 0,
      flag_do: doBit,
      options: [],
    }],
  });
}

function queryUdp(port: number, query: Buffer): Promise<Buffer> {
  const socket = dgram.createSocket("udp4");
  return new Promise((resolve, reject) => {
    socket.once("error", reject);
    socket.once("message", (response) => {
      socket.close();
      resolve(Buffer.from(response));
    });
    socket.send(query, port, "127.0.0.1", (error) => {
      if (error) {
        socket.close();
        reject(error);
      }
    });
  });
}

function queryTcp(port: number, query: Buffer): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection(port, "127.0.0.1");
    let output = Buffer.alloc(0);
    socket.once("error", reject);
    socket.on("data", (chunk) => {
      output = Buffer.concat([output, Buffer.from(chunk)]);
      if (output.length < 2) return;
      const length = output.readUInt16BE(0);
      if (output.length < length + 2) return;
      socket.destroy();
      resolve(output.subarray(2, length + 2));
    });
    socket.once("connect", () => {
      socket.write(dnsPacket.streamEncode(dnsPacket.decode(query)));
    });
  });
}

test("authoritative core answers supported records and SOA", () => {
  const manager = createManager();
  const cases: Array<[string, string, number]> = [
    ["example.test", "A", 1],
    ["v6.example.test", "AAAA", 1],
    ["example.test", "MX", 1],
    ["example.test", "TXT", 1],
    ["example.test", "NS", 1],
    ["example.test", "SOA", 1],
    ["example.test", "CAA", 1],
    ["_sip._tcp.example.test", "SRV", 1],
    ["4.example.test", "PTR", 1],
  ];
  for (const [name, type, count] of cases) {
    const result = manager.query(name, type);
    assert.equal(result.rcode, "NOERROR");
    assert.equal(result.answers.length, count);
  }
});

test("authoritative core distinguishes NXDOMAIN and NODATA", () => {
  const manager = createManager();
  const outside = manager.query("outside.invalid", "A");
  assert.equal(outside.zoneMatched, false);
  assert.equal(outside.rcode, "REFUSED");
  const missing = manager.query("v6.example.test", "A");
  assert.equal(missing.zoneMatched, true);
  assert.equal(missing.rcode, "NOERROR");
  assert.equal(missing.answers.length, 0);
  assert.equal(missing.authorities.length, 1);
  assert.equal(missing.authorities[0]?.type, "SOA");
});

test("DNSSEC DO queries include matching signatures and signed negative proofs", () => {
  const server = new AuthoritativeDnsServer(createSignedManager().manager);

  const aResponse = dnsPacket.decode(
    server.processPacket(dnssecQuery("example.test", "A")),
  );
  assert.equal(aResponse.answers?.some((answer) => answer.type === "A"), true);
  assert.equal(
    aResponse.answers?.some(
      (answer) => answer.type === "RRSIG" && answer.data.typeCovered === "A",
    ),
    true,
  );
  assert.equal(
    aResponse.additionals?.some(
      (answer) => answer.type === "OPT" && answer.flag_do,
    ),
    true,
  );

  const dnskeyResponse = dnsPacket.decode(
    server.processPacket(dnssecQuery("example.test", "DNSKEY")),
  );
  assert.equal(
    dnskeyResponse.answers?.filter((answer) => answer.type === "DNSKEY").length,
    2,
  );
  assert.equal(
    dnskeyResponse.answers?.some(
      (answer) =>
        answer.type === "RRSIG" && answer.data.typeCovered === "DNSKEY",
    ),
    true,
  );

  const nodata = dnsPacket.decode(
    server.processPacket(dnssecQuery("example.test", "AAAA")),
  );
  assert.equal(nodata.flags! & 0x0f, 0);
  assert.equal(nodata.answers?.length, 0);
  assert.equal(nodata.authorities?.some((answer) => answer.type === "SOA"), true);
  assert.equal(nodata.authorities?.some((answer) => answer.type === "NSEC"), true);
  assert.equal(
    nodata.authorities?.some(
      (answer) => answer.type === "RRSIG" && answer.data.typeCovered === "NSEC",
    ),
    true,
  );

  const nxdomain = dnsPacket.decode(
    server.processPacket(dnssecQuery("absent.example.test", "A")),
  );
  assert.equal(nxdomain.flags! & 0x0f, 3);
  assert.equal(nxdomain.authorities?.some((answer) => answer.type === "NSEC"), true);
});

test("DO=0 omits unsolicited signatures and UDP truncates oversized responses", () => {
  const server = new AuthoritativeDnsServer(createSignedManager().manager);
  const ordinary = dnsPacket.decode(
    server.processPacket(dnssecQuery("example.test", "A", false)),
  );
  assert.equal(
    ordinary.answers?.some((answer) => answer.type === "RRSIG"),
    false,
  );

  const largeZone: AuthoritativeZone = {
    ...zone,
    records: Array.from({ length: 10 }, (_, index) => ({
      name: "@",
      type: "TXT" as const,
      content: `${index}-${"x".repeat(220)}`,
      ttl: 300,
      priority: 0,
      weight: 0,
      port: 0,
      caaFlags: 0,
      caaTag: "",
    })),
  };
  const largeManager = new AuthoritativeZoneManager({} as never);
  largeManager.loadSnapshot([largeZone]);
  const largeServer = new AuthoritativeDnsServer(largeManager);
  const query = dnsPacket.encode({
    type: "query",
    id: 714,
    questions: [{ type: "TXT", name: "example.test", class: "IN" }],
  });
  const udp = dnsPacket.decode(largeServer.processPacket(query, "udp"));
  const tcp = dnsPacket.decode(largeServer.processPacket(query, "tcp"));
  assert.equal(udp.flag_tc, true);
  assert.equal(udp.answers?.length, 0);
  assert.equal(tcp.flag_tc, false);
  assert.equal(tcp.answers?.length, 10);
});

test("DNSSEC queries fail closed for expired or missing RRset signatures", () => {
  const signedZone = createSignedManager().manager.listZones()[0]!;
  const query = dnssecQuery("example.test", "A");

  const missingSignatureManager = new AuthoritativeZoneManager({} as never);
  missingSignatureManager.loadSnapshot([{
    ...signedZone,
    dnssecSignatures: signedZone.dnssecSignatures.filter(
      (signature) => signature.typeCovered !== "A",
    ),
  }]);
  const missingSignatureResponse = dnsPacket.decode(
    new AuthoritativeDnsServer(missingSignatureManager).processPacket(query),
  );
  assert.equal(missingSignatureResponse.flags! & 0x0f, 2);

  const expiredSignatureManager = new AuthoritativeZoneManager({} as never);
  expiredSignatureManager.loadSnapshot([{
    ...signedZone,
    dnssecSignatures: signedZone.dnssecSignatures.map((signature) => ({
      ...signature,
      inceptionEpoch: 1,
      expirationEpoch: 2,
    })),
  }]);
  const expiredSignatureResponse = dnsPacket.decode(
    new AuthoritativeDnsServer(expiredSignatureManager).processPacket(query),
  );
  assert.equal(expiredSignatureResponse.flags! & 0x0f, 2);
});

const hasDelv = spawnSync("delv", ["-v"], { encoding: "utf8" }).status === 0;

async function validateWithDelv(
  anchorFile: string,
  zoneName: string,
  port: number,
  name: string,
  type: string,
): Promise<{
  readonly status: number | null;
  readonly stdout: string;
  readonly stderr: string;
}> {
  return await new Promise((resolve, reject) => {
    const child = spawn(
      "delv",
      [
        "-a",
        anchorFile,
        `+root=${zoneName}`,
        "@127.0.0.1",
        "-p",
        String(port),
        name,
        type,
        "+dnssec",
        "+vtrace",
      ],
      { timeout: 10_000, stdio: ["ignore", "pipe", "pipe"] },
    );
    let stdout = "";
    let stderr = "";
    child.stdout.setEncoding("utf8").on("data", (chunk: string) => {
      stdout += chunk;
    });
    child.stderr.setEncoding("utf8").on("data", (chunk: string) => {
      stderr += chunk;
    });
    child.once("error", reject);
    child.once("close", (status) => resolve({ status, stdout, stderr }));
  });
}

test("BIND delv independently validates actual UDP/TCP signed DNS responses", {
  skip: !hasDelv && "BIND delv is not installed",
}, async (t) => {
  const { manager, ksk } = createSignedManager();
  const server = new AuthoritativeDnsServer(
    manager,
    "127.0.0.1",
    "127.0.0.1",
    0,
    0,
  );
  await server.start();
  const status = server.getStatus();
  assert.ok(status.udpPort);
  assert.ok(status.tcpPort);
  const temporaryDirectory = await mkdtemp(join(tmpdir(), "novaedge-dnssec-"));
  try {
    const anchorFile = join(temporaryDirectory, "anchor.key");
    await writeFile(
      anchorFile,
      `trust-anchors { "${zone.domain}." static-ds ${ksk.public.keyTag} ${ksk.public.algorithm} 2 "${dnskeyDsDigest(zone.domain, ksk.public)}"; };\n`,
    );

    const udpPacket = dnssecQuery(zone.domain, "A");
    const udpResponse = dnsPacket.decode(
      await queryUdp(status.udpPort, udpPacket),
    );
    assert.equal(
      udpResponse.answers?.some(
        (answer) => answer.type === "RRSIG" && answer.data.typeCovered === "A",
      ),
      true,
    );
    const tcpResponse = dnsPacket.decode(
      await queryTcp(status.tcpPort, dnssecQuery(zone.domain, "DNSKEY")),
    );
    assert.equal(
      tcpResponse.answers?.some(
        (answer) =>
          answer.type === "RRSIG" && answer.data.typeCovered === "DNSKEY",
      ),
      true,
    );

    for (const [name, type] of [
      [zone.domain, "A"],
      [zone.domain, "AAAA"],
      [`absent.${zone.domain}`, "A"],
    ] as const) {
      const validation = await new Promise<{
        readonly status: number | null;
        readonly stdout: string;
        readonly stderr: string;
      }>((resolve, reject) => {
        const child = spawn(
          "delv",
          [
            "-a",
            anchorFile,
            `+root=${zone.domain}`,
            "@127.0.0.1",
            "-p",
            String(status.udpPort),
            name,
            type,
            "+dnssec",
            "+vtrace",
          ],
          { timeout: 10_000, stdio: ["ignore", "pipe", "pipe"] },
        );
        let stdout = "";
        let stderr = "";
        child.stdout.setEncoding("utf8").on("data", (chunk: string) => {
          stdout += chunk;
        });
        child.stderr.setEncoding("utf8").on("data", (chunk: string) => {
          stderr += chunk;
        });
        child.once("error", reject);
        child.once("close", (exitStatus) => {
          resolve({ status: exitStatus, stdout, stderr });
        });
      });
      assert.equal(
        validation.status,
        0,
        `${name} ${type}: ${validation.stdout}${validation.stderr}`,
      );
      assert.match(
        validation.stdout + validation.stderr,
        /fully validated/i,
      );
      t.diagnostic(`${name} ${type}: independently fully validated by BIND delv`);
    }
  } finally {
    await server.stop();
    await rm(temporaryDirectory, { recursive: true, force: true });
  }
});

test("BIND delv validates dual-signing and final ZSK rollover snapshots", {
  skip: !hasDelv && "BIND delv is not installed",
}, async (t) => {
  const { manager, ksk, zsk: oldZsk } = createSignedManager();
  const signedZone = manager.listZones()[0]!;
  const masterKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
  const replacementZsk = generateDnssecKeyPair("ZSK", masterKey, zone.domain);
  const inception = new Date(Date.now() - 60_000);
  const expiration = new Date(Date.now() + 3_600_000);
  const answerRecords = [{
    type: "A" as const,
    content: "192.0.2.10",
    priority: 0,
    weight: 0,
    port: 0,
    caaFlags: 0,
    caaTag: "",
  }];
  const soaRecords = [{
    type: "SOA" as const,
    content: "",
    priority: 0,
    weight: 0,
    port: 0,
    caaFlags: 0,
    caaTag: "",
    mname: zone.soa!.mname,
    rname: zone.soa!.rname,
    serial: zone.soa!.serial,
    refresh: zone.soa!.refresh,
    retry: zone.soa!.retry,
    expire: zone.soa!.expire,
    minimum: zone.soa!.minimum,
  }];
  const nsec = signedZone.dnssecNsecs[0]!;
  const nsecRecords = [{
    type: "NSEC" as const,
    content: "",
    priority: 0,
    weight: 0,
    port: 0,
    caaFlags: 0,
    caaTag: "",
    nextDomain: nsec.nextDomain,
    rrtypes: nsec.rrtypes,
  }];
  const dataRrsets = [
    { type: "A" as const, ttl: 300, records: answerRecords },
    { type: "SOA" as const, ttl: zone.soa!.ttl, records: soaRecords },
    { type: "NSEC" as const, ttl: zone.defaultTtl, records: nsecRecords },
  ];
  const replacementSignatures = dataRrsets.map((rrset) =>
    signRrset(
      zone.domain,
      rrset.type,
      rrset.ttl,
      rrset.records,
      replacementZsk.privatePem,
      replacementZsk.public,
      zone.domain,
      inception,
      expiration,
    ),
  );
  const publishedKeys = [
    ...signedZone.dnssecKeys,
    {
      flags: replacementZsk.public.flags,
      keyTag: replacementZsk.public.keyTag,
      algorithm: replacementZsk.public.algorithm,
      publicKey: replacementZsk.public.publicKey,
    },
  ];
  const dnskeyRecords = publishedKeys.map((key) => ({
    type: "DNSKEY" as const,
    content: key.publicKey.toString("base64"),
    priority: 0,
    weight: 0,
    port: 0,
    caaFlags: key.flags,
    caaTag: "",
  }));
  const dualDnskeySignature = signRrset(
    zone.domain,
    "DNSKEY",
    zone.defaultTtl,
    dnskeyRecords,
    ksk.privatePem,
    ksk.public,
    zone.domain,
    inception,
    expiration,
  );
  const dualZone: AuthoritativeZone = {
    ...signedZone,
    dnssecKeys: publishedKeys,
    dnssecSignatures: [
      ...signedZone.dnssecSignatures.filter(
        (signature) => signature.typeCovered !== "DNSKEY",
      ),
      ...replacementSignatures,
      dualDnskeySignature,
    ],
  };
  const finalKeys = publishedKeys.filter((key) => key.keyTag !== oldZsk.public.keyTag);
  const finalDnskeySignature = signRrset(
    zone.domain,
    "DNSKEY",
    zone.defaultTtl,
    finalKeys.map((key) => ({
      type: "DNSKEY" as const,
      content: key.publicKey.toString("base64"),
      priority: 0,
      weight: 0,
      port: 0,
      caaFlags: key.flags,
      caaTag: "",
    })),
    ksk.privatePem,
    ksk.public,
    zone.domain,
    inception,
    expiration,
  );
  const finalZone: AuthoritativeZone = {
    ...dualZone,
    dnssecKeys: finalKeys,
    dnssecSignatures: [...replacementSignatures, finalDnskeySignature],
  };
  const invalidRetirementZone: AuthoritativeZone = {
    ...finalZone,
    dnssecSignatures: [
      ...signedZone.dnssecSignatures.filter(
        (signature) => signature.typeCovered !== "DNSKEY",
      ),
      finalDnskeySignature,
    ],
  };

  const server = new AuthoritativeDnsServer(
    manager,
    "127.0.0.1",
    "127.0.0.1",
    0,
    0,
  );
  await server.start();
  const status = server.getStatus();
  assert.ok(status.udpPort);
  const temporaryDirectory = await mkdtemp(join(tmpdir(), "novaedge-zsk-rollover-"));
  try {
    const anchorFile = join(temporaryDirectory, "anchor.key");
    await writeFile(
      anchorFile,
      `trust-anchors { "${zone.domain}." static-ds ${ksk.public.keyTag} ${ksk.public.algorithm} 2 "${dnskeyDsDigest(zone.domain, ksk.public)}"; };\n`,
    );
    for (const [phase, snapshot, dnskeyCount] of [
      ["dual signing", dualZone, 3],
      ["old key retired", finalZone, 2],
    ] as const) {
      manager.loadSnapshot([snapshot]);
      const dnskeyResponse = dnsPacket.decode(
        server.processPacket(dnssecQuery(zone.domain, "DNSKEY")),
      );
      assert.equal(
        dnskeyResponse.answers?.filter((answer) => answer.type === "DNSKEY").length,
        dnskeyCount,
        phase,
      );
      for (const [name, type] of [
        [zone.domain, "A"],
        [`absent.${zone.domain}`, "A"],
      ] as const) {
        const result = await validateWithDelv(
          anchorFile,
          zone.domain,
          status.udpPort,
          name,
          type,
        );
        const output = result.stdout + result.stderr;
        assert.match(output, /fully validated/i, `${phase}, ${name}: ${output}`);
        t.diagnostic(`${phase}, ${name}: independently fully validated by BIND delv`);
      }
    }

    manager.loadSnapshot([invalidRetirementZone]);
    const invalid = await validateWithDelv(
      anchorFile,
      zone.domain,
      status.udpPort,
      zone.domain,
      "A",
    );
    const invalidOutput = invalid.stdout + invalid.stderr;
    assert.doesNotMatch(invalidOutput, /fully validated/i);
    t.diagnostic(`invalid retirement state rejected: ${invalidOutput.trim().slice(-800)}`);
  } finally {
    await server.stop();
    await rm(temporaryDirectory, { recursive: true, force: true });
  }
});

test("BIND delv rejects broken DNSKEY, RRSIG, and NSEC states", {
  skip: !hasDelv && "BIND delv is not installed",
}, async (t) => {
  const { manager, ksk } = createSignedManager();
  const signedZone = manager.listZones()[0]!;
  const masterKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
  const wrongKsk = generateDnssecKeyPair("KSK", masterKey, zone.domain);
  const alteredSignatures = signedZone.dnssecSignatures.map((signature) => {
    if (signature.typeCovered !== "A") return signature;
    const value = Buffer.from(signature.signature);
    value[0] = value[0]! ^ 1;
    return { ...signature, signature: value };
  });
  const scenarios: Array<{
    readonly label: string;
    readonly snapshot: AuthoritativeZone;
    readonly name: string;
    readonly type: RecordType;
    readonly failClosed?: boolean;
  }> = [
    {
      label: "wrong DNSKEY",
      snapshot: {
        ...signedZone,
        dnssecKeys: signedZone.dnssecKeys.map((key) =>
          key.flags === 257
            ? {
                ...key,
                keyTag: wrongKsk.public.keyTag,
                algorithm: wrongKsk.public.algorithm,
                publicKey: wrongKsk.public.publicKey,
              }
            : key,
        ),
      },
      name: zone.domain,
      type: "A",
    },
    {
      label: "missing DNSKEY",
      snapshot: {
        ...signedZone,
        dnssecKeys: signedZone.dnssecKeys.filter((key) => key.flags !== 257),
      },
      name: zone.domain,
      type: "A",
    },
    {
      label: "modified RRSIG",
      snapshot: { ...signedZone, dnssecSignatures: alteredSignatures },
      name: zone.domain,
      type: "A",
    },
    {
      label: "missing RRSIG",
      snapshot: {
        ...signedZone,
        dnssecSignatures: signedZone.dnssecSignatures.filter(
          (signature) => signature.typeCovered !== "A",
        ),
      },
      name: zone.domain,
      type: "A",
      failClosed: true,
    },
    {
      label: "invalid NSEC proof",
      snapshot: {
        ...signedZone,
        dnssecNsecs: signedZone.dnssecNsecs.map((nsec) => ({
          ...nsec,
          nextDomain: "broken.example.test",
        })),
      },
      name: `absent.${zone.domain}`,
      type: "A",
    },
    {
      label: "expired signatures",
      snapshot: {
        ...signedZone,
        dnssecSignatures: signedZone.dnssecSignatures.map((signature) => ({
          ...signature,
          inceptionEpoch: 1,
          expirationEpoch: 2,
        })),
      },
      name: zone.domain,
      type: "A",
      failClosed: true,
    },
    {
      label: "future inception",
      snapshot: {
        ...signedZone,
        dnssecSignatures: signedZone.dnssecSignatures.map((signature) => ({
          ...signature,
          inceptionEpoch: Math.floor(Date.now() / 1000) + 3600,
          expirationEpoch: Math.floor(Date.now() / 1000) + 7200,
        })),
      },
      name: zone.domain,
      type: "A",
      failClosed: true,
    },
  ];

  const server = new AuthoritativeDnsServer(
    manager,
    "127.0.0.1",
    "127.0.0.1",
    0,
    0,
  );
  await server.start();
  const status = server.getStatus();
  assert.ok(status.udpPort);
  const temporaryDirectory = await mkdtemp(join(tmpdir(), "novaedge-dnssec-matrix-"));
  try {
    const anchorFile = join(temporaryDirectory, "anchor.key");
    await writeFile(
      anchorFile,
      `trust-anchors { "${zone.domain}." static-ds ${ksk.public.keyTag} ${ksk.public.algorithm} 2 "${dnskeyDsDigest(zone.domain, ksk.public)}"; };\n`,
    );
    for (const scenario of scenarios) {
      manager.loadSnapshot([scenario.snapshot]);
      if (scenario.failClosed) {
        const response = dnsPacket.decode(
          server.processPacket(dnssecQuery(scenario.name, scenario.type)),
        );
        assert.equal(response.flags! & 0x0f, 2, scenario.label);
      }
      const result = await validateWithDelv(
        anchorFile,
        zone.domain,
        status.udpPort,
        scenario.name,
        scenario.type,
      );
      const output = result.stdout + result.stderr;
      assert.doesNotMatch(output, /fully validated/i, scenario.label);
      t.diagnostic(`${scenario.label}: ${output.trim().slice(-800)}`);
    }
  } finally {
    await server.stop();
    await rm(temporaryDirectory, { recursive: true, force: true });
  }
});

test("BIND delv independently rejects expired, future and missing RRSIG fixtures", {
  skip: !hasDelv && "BIND delv is not installed",
}, async (t) => {
  const { manager, ksk, zsk } = createSignedManager();
  const dnskeyAnswers = manager.query(zone.domain, "DNSKEY", true).answers;
  const aAnswers = manager.query(zone.domain, "A", true).answers.filter(
    (answer) => answer.type === "A",
  );
  const now = Math.floor(Date.now() / 1000);
  const answerRecords = [{
    type: "A",
    content: "192.0.2.10",
    priority: 0,
    weight: 0,
    port: 0,
    caaFlags: 0,
    caaTag: "",
  }];
  const makeSignatureAnswer = (
    inceptionEpoch: number,
    expirationEpoch: number,
  ) => {
    const signature = signRrset(
      zone.domain,
      "A",
      300,
      answerRecords,
      zsk.privatePem,
      zsk.public,
      zone.domain,
      new Date(inceptionEpoch * 1000),
      new Date(expirationEpoch * 1000),
    );
    return {
      type: "RRSIG" as const,
      name: signature.ownerName,
      ttl: signature.originalTtl,
      class: "IN" as const,
      data: {
        typeCovered: signature.typeCovered,
        algorithm: signature.algorithm,
        labels: signature.labels,
        originalTTL: signature.originalTtl,
        expiration: signature.expirationEpoch,
        inception: signature.inceptionEpoch,
        keyTag: signature.keyTag,
        signersName: signature.signersName,
        signature: signature.signature,
      },
    };
  };
  const expiredAnswers = [
    ...aAnswers,
    makeSignatureAnswer(now - 7_200, now - 3_600),
  ];
  const futureAnswers = [
    ...aAnswers,
    makeSignatureAnswer(now + 3_600, now + 7_200),
  ];
  let servedAAnswers: typeof expiredAnswers = [];
  const fixture = dgram.createSocket("udp4");
  fixture.on("message", (packet, remote) => {
    const query = dnsPacket.decode(packet);
    const question = query.questions?.[0];
    if (!question) return;
    const answers = question.type === "DNSKEY"
      ? [...dnskeyAnswers]
      : question.type === "A"
        ? servedAAnswers
        : [];
    const response = dnsPacket.encode({
      type: "response",
      id: query.id ?? 0,
      flags: 0x8400,
      questions: [question],
      answers,
      authorities: [],
      additionals: [],
    });
    fixture.send(response, remote.port, remote.address);
  });
  await new Promise<void>((resolve, reject) => {
    fixture.once("error", reject);
    fixture.bind(0, "127.0.0.1", resolve);
  });
  const address = fixture.address();
  assert.notEqual(typeof address, "string");
  const port = address.port;
  const temporaryDirectory = await mkdtemp(join(tmpdir(), "novaedge-delv-time-"));
  try {
    const anchorFile = join(temporaryDirectory, "anchor.key");
    await writeFile(
      anchorFile,
      `trust-anchors { "${zone.domain}." static-ds ${ksk.public.keyTag} ${ksk.public.algorithm} 2 "${dnskeyDsDigest(zone.domain, ksk.public)}"; };\n`,
    );
    const cases = [
      {
        label: "expired, cryptographically signed RRSIG",
        answers: expiredAnswers,
        expected: /expired/i,
      },
      {
        label: "future-inception, cryptographically signed RRSIG",
        answers: futureAnswers,
        expected: /not yet valid|inception|validity period/i,
      },
      {
        label: "missing A RRSIG",
        answers: aAnswers,
        expected: /insecurity proof failed|should be secure/i,
      },
    ] as const;
    for (const scenario of cases) {
      servedAAnswers = scenario.answers;
      const result = await validateWithDelv(
        anchorFile,
        zone.domain,
        port,
        zone.domain,
        "A",
      );
      const output = result.stdout + result.stderr;
      assert.doesNotMatch(output, /fully validated/i, scenario.label);
      assert.match(output, scenario.expected, `${scenario.label}: ${output}`);
      t.diagnostic(`${scenario.label}: ${output.trim().slice(-1_200)}`);
    }
  } finally {
    await new Promise<void>((resolve) => fixture.close(() => resolve()));
    await rm(temporaryDirectory, { recursive: true, force: true });
  }
});

test("BIND delv rejects a mismatched DS trust anchor", {
  skip: !hasDelv && "BIND delv is not installed",
}, async (t) => {
  const { manager, ksk } = createSignedManager();
  const server = new AuthoritativeDnsServer(
    manager,
    "127.0.0.1",
    "127.0.0.1",
    0,
    0,
  );
  await server.start();
  const status = server.getStatus();
  assert.ok(status.udpPort);
  const temporaryDirectory = await mkdtemp(join(tmpdir(), "novaedge-dnssec-bad-ds-"));
  try {
    const wrongDigest = `${dnskeyDsDigest(zone.domain, ksk.public)[0] === "0" ? "1" : "0"}${dnskeyDsDigest(zone.domain, ksk.public).slice(1)}`;
    const anchorFile = join(temporaryDirectory, "wrong-anchor.key");
    await writeFile(
      anchorFile,
      `trust-anchors { "${zone.domain}." static-ds ${ksk.public.keyTag} ${ksk.public.algorithm} 2 "${wrongDigest}"; };\n`,
    );
    const result = await new Promise<{
      readonly status: number | null;
      readonly stdout: string;
      readonly stderr: string;
    }>((resolve, reject) => {
      const child = spawn(
        "delv",
        [
          "-a",
          anchorFile,
          `+root=${zone.domain}`,
          "@127.0.0.1",
          "-p",
          String(status.udpPort),
          zone.domain,
          "A",
          "+dnssec",
          "+vtrace",
        ],
        { timeout: 10_000, stdio: ["ignore", "pipe", "pipe"] },
      );
      let stdout = "";
      let stderr = "";
      child.stdout.setEncoding("utf8").on("data", (chunk: string) => {
        stdout += chunk;
      });
      child.stderr.setEncoding("utf8").on("data", (chunk: string) => {
        stderr += chunk;
      });
      child.once("error", reject);
      child.once("close", (exitStatus) => resolve({ status: exitStatus, stdout, stderr }));
    });
    const output = result.stdout + result.stderr;
    assert.doesNotMatch(output, /fully validated/i);
    assert.match(output, /no DNSKEY matching DS|broken trust chain/i);
    t.diagnostic("wrong DS rejected by BIND delv: broken trust chain");
  } finally {
    await server.stop();
    await rm(temporaryDirectory, { recursive: true, force: true });
  }
});

test("BIND delv rejects modified data with an unchanged RRSIG", {
  skip: !hasDelv && "BIND delv is not installed",
}, async (t) => {
  const { manager, ksk } = createSignedManager();
  const signedZone = manager.listZones()[0]!;
  manager.loadSnapshot([{
    ...signedZone,
    records: signedZone.records.map((record) =>
      record.name === "@" && record.type === "A"
        ? { ...record, content: "192.0.2.99" }
        : record,
    ),
  }]);

  const server = new AuthoritativeDnsServer(
    manager,
    "127.0.0.1",
    "127.0.0.1",
    0,
    0,
  );
  await server.start();
  const status = server.getStatus();
  assert.ok(status.udpPort);
  const temporaryDirectory = await mkdtemp(join(tmpdir(), "novaedge-dnssec-tampered-"));
  try {
    const anchorFile = join(temporaryDirectory, "anchor.key");
    await writeFile(
      anchorFile,
      `trust-anchors { "${zone.domain}." static-ds ${ksk.public.keyTag} ${ksk.public.algorithm} 2 "${dnskeyDsDigest(zone.domain, ksk.public)}"; };\n`,
    );
    const result = await new Promise<{
      readonly status: number | null;
      readonly stdout: string;
      readonly stderr: string;
    }>((resolve, reject) => {
      const child = spawn(
        "delv",
        [
          "-a",
          anchorFile,
          `+root=${zone.domain}`,
          "@127.0.0.1",
          "-p",
          String(status.udpPort),
          zone.domain,
          "A",
          "+dnssec",
          "+vtrace",
        ],
        { timeout: 10_000, stdio: ["ignore", "pipe", "pipe"] },
      );
      let stdout = "";
      let stderr = "";
      child.stdout.setEncoding("utf8").on("data", (chunk: string) => {
        stdout += chunk;
      });
      child.stderr.setEncoding("utf8").on("data", (chunk: string) => {
        stderr += chunk;
      });
      child.once("error", reject);
      child.once("close", (exitStatus) => resolve({ status: exitStatus, stdout, stderr }));
    });
    const output = result.stdout + result.stderr;
    assert.doesNotMatch(output, /fully validated/i);
    assert.match(
      output,
      /broken trust chain|no valid RRSIG|signature verification failed|failed to verify|no valid signature/i,
    );
    t.diagnostic("modified signed data rejected by BIND delv");
  } finally {
    await server.stop();
    await rm(temporaryDirectory, { recursive: true, force: true });
  }
});

test("authoritative core rejects malformed packets and reports refusal", () => {
  const manager = createManager();
  const server = new AuthoritativeDnsServer(manager);
  const malformed = server.processPacket(Buffer.from([1, 2, 3]));
  assert.equal(malformed.length, 12);
  assert.equal(server.getStatus().malformedPacketCount, 1);
});

test("UDP authoritative server answers a real DNS packet on loopback", async () => {
  const manager = createManager();
  const server = new AuthoritativeDnsServer(manager, "127.0.0.1", "127.0.0.1", 0, 0);
  await server.start();
  const status = server.getStatus();
  assert.equal(status.listening, true);
  assert.equal(status.publicOperational, false);
  assert.ok(status.udpPort);

  const socket = dgram.createSocket("udp4");
  const query = dnsPacket.encode({
    type: "query",
    id: 1234,
    flags: dnsPacket.RECURSION_DESIRED,
    questions: [{ type: "A", name: "example.test", class: "IN" }],
  });
  const response = await new Promise<Buffer>((resolve, reject) => {
    socket.once("error", reject);
    socket.on("message", resolve);
    socket.send(query, 0, query.length, status.udpPort!, "127.0.0.1");
  });
  socket.close();
  const decoded = dnsPacket.decode(response);
  assert.equal(decoded.flag_aa, true);
  assert.equal(decoded.answers?.[0]?.type, "A");
  await server.stop();
});

test("TCP authoritative server answers DNS packets on loopback", async () => {
  const manager = createManager();
  const server = new AuthoritativeDnsServer(manager, "127.0.0.1", "127.0.0.1", 0, 0);
  await server.start();
  const status = server.getStatus();
  assert.ok(status.tcpPort);

  const response = await new Promise<Buffer>((resolve, reject) => {
    const socket = net.createConnection(status.tcpPort!, "127.0.0.1");
    socket.once("error", reject);
    let output = Buffer.alloc(0);
    socket.on("data", (chunk) => {
      output = Buffer.concat([
        output,
        typeof chunk === "string" ? Buffer.from(chunk) : Buffer.from(chunk),
      ]);
      if (output.length >= 2) {
        const length = output.readUInt16BE(0);
        if (output.length >= length + 2) {
          socket.destroy();
          resolve(Buffer.from(output.subarray(2, length + 2)));
        }
      }
    });
    const query = dnsPacket.encode({
      type: "query",
      id: 4321,
      flags: 0,
      questions: [{ type: "NS", name: "example.test", class: "IN" }],
    });
    socket.write(dnsPacket.streamEncode(dnsPacket.decode(query)));
  });
  const decoded = dnsPacket.decode(response);
  assert.equal(decoded.flag_aa, true);
  assert.equal(decoded.answers?.[0]?.type, "NS");
  await server.stop();
});

test("zone reload snapshot is atomic and rejects malformed snapshots", () => {
  const manager = createManager();
  const previous = manager.getZone("example.test");
  assert.ok(previous);
  assert.throws(() => manager.loadSnapshot([
    { ...zone, domain: "" },
  ]));
  assert.equal(manager.getZone("example.test")?.version, previous.version);
});

test("AXFR and IXFR transfer simulation is authorization-gated", () => {
  const unauthorized = planZoneTransfer("AXFR", 10, 9, false);
  assert.equal(unauthorized.allowed, false);
  const axfr = planZoneTransfer("AXFR", 10, 9, true);
  assert.equal(axfr.allowed, true);
  assert.equal(axfr.changesRequired, true);
  const ixfrCurrent = planZoneTransfer("IXFR", 10, 10, true);
  assert.equal(ixfrCurrent.allowed, true);
  assert.equal(ixfrCurrent.changesRequired, false);
});
