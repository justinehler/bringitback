#!/usr/bin/env node
import { createServer } from "vite";

process.env.REQUIRE_ALL_LOCALES = "1";

const server = await createServer({
  server: { middlewareMode: true },
  logLevel: "error",
});

try {
  await server.ssrLoadModule("/src/i18n/i18n.test.ts");
  await server.ssrLoadModule("/src/lib/videoThumb.test.ts");
  await server.ssrLoadModule("/src/state/listingFreeze.test.ts");
  await server.ssrLoadModule("/src/state/viewport.test.ts");
} finally {
  await server.close();
}
