#!/usr/bin/env node
import { registerWarpMasque } from "../src/warp-register.js";

try {
  const cfg = await registerWarpMasque();
  process.stdout.write(JSON.stringify(cfg, null, 2) + "\n");
} catch (err) {
  console.error(`Error: ${err.message}`);
  process.exit(1);
}
