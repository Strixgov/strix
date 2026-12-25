#!/usr/bin/env node
// prepublishOnly: a Guard pinned to an older proxy would ship without its fixes
// (writes that look like reads, late approvals), so it must not be published.
import { PROXY_VERSION, MIN_PROXY_VERSION, versionAtLeast } from "../src/init.mjs";

const pinned = process.argv[2] ?? PROXY_VERSION;
if (!versionAtLeast(pinned, MIN_PROXY_VERSION)) {
  console.error(`@strixgov/guard: refusing to publish. It launches @strixgov/mcp-proxy@${pinned} and needs ${MIN_PROXY_VERSION} or newer. Publish that proxy, date it in its CHANGELOG, raise PROXY_VERSION in src/init.mjs, run the tests, then publish Guard.`);
  process.exit(1);
}
