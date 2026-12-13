import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createRequire } from "node:module";

const apiRequire = createRequire(new URL("../package.json", import.meta.url));
const webRequire = createRequire(new URL("../../web/package.json", import.meta.url));
const runtimeHeader = process.report.getReport().header;
const libc = runtimeHeader.glibcVersionRuntime ? "gnu" : "musl";
const architecture = {
  x64: "x64",
  arm64: "arm64",
}[process.arch];

assert.equal(process.platform, "linux", "The compatibility smoke test expects Linux");
assert.ok(architecture, `Unsupported native module architecture: ${process.arch}`);

const argon2 = apiRequire("argon2");
const sharp = apiRequire("sharp");
const nextSwcPackage = `@next/swc-linux-${architecture}-${libc}`;
const nextSwcPath = webRequire.resolve(nextSwcPackage);
const nextSwc = webRequire(nextSwcPackage);
assert.equal(typeof nextSwc.transformSync, "function");

const testValue = "novaedge-node-runtime-compatibility";
const hash = await argon2.hash(testValue, {
  memoryCost: 8_192,
  parallelism: 1,
  timeCost: 1,
});
assert.equal(await argon2.verify(hash, testValue), true);

const png = await sharp({
  create: {
    width: 1,
    height: 1,
    channels: 4,
    background: { r: 0, g: 0, b: 0, alpha: 0 },
  },
}).png().toBuffer();
assert.ok(png.length > 0);

const nativeAddons = process.report.getReport().sharedObjects
  .filter((path) => path.endsWith(".node"));
const selected = {
  argon2: nativeAddons.find((path) => path.includes("/argon2/")),
  sharp: nativeAddons.find((path) => path.includes("/sharp-")),
  nextSwc: nativeAddons.find((path) => path === nextSwcPath),
};
for (const [moduleName, path] of Object.entries(selected)) {
  assert.ok(path, `Unable to identify the loaded ${moduleName} native binary`);
}

console.log(JSON.stringify({
  node: process.version,
  npm: execFileSync("npm", ["--version"], { encoding: "utf8" }).trim(),
  platform: process.platform,
  architecture: process.arch,
  libc: libc === "gnu" ? `glibc ${runtimeHeader.glibcVersionRuntime}` : "musl",
  modules: {
    argon2: { version: apiRequire("argon2/package.json").version, binary: selected.argon2 },
    sharp: {
      version: sharp.versions.sharp,
      libvips: sharp.versions.vips,
      binary: selected.sharp,
    },
    nextSwc: { package: nextSwcPackage, binary: selected.nextSwc },
  },
}, null, 2));
