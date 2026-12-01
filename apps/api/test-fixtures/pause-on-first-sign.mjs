import crypto from "node:crypto";
import { syncBuiltinESMExports } from "node:module";

const originalSign = crypto.sign;
let paused = false;

crypto.sign = (...args) => {
  if (!paused) {
    paused = true;
    process.send?.({ type: "dnssec-crypto-sign-entered" });
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0);
  }
  return originalSign(...args);
};

syncBuiltinESMExports();
