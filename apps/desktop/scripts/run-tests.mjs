#!/usr/bin/env node
import { createServer } from "vite";

process.env.REQUIRE_ALL_LOCALES = "1";

const server = await createServer({
  server: { middlewareMode: true },
  logLevel: "error",
});

try {
  await server.ssrLoadModule("/src/i18n/i18n.test.ts");
  await server.ssrLoadModule("/src/lib/format.test.ts");
  await server.ssrLoadModule("/src/lib/highlight.test.ts");
  await server.ssrLoadModule("/src/lib/timeBounds.test.ts");
  await server.ssrLoadModule("/src/lib/seeded.test.ts");
  await server.ssrLoadModule("/src/lib/platform.test.ts");
  await server.ssrLoadModule("/src/lib/videoThumb.test.ts");
  await server.ssrLoadModule("/src/state/listingFreeze.test.ts");
  await server.ssrLoadModule("/src/state/viewport.test.ts");
  await server.ssrLoadModule("/src/state/store_actions.test.ts");
  await server.ssrLoadModule("/src/api/mock_backend.test.ts");
  await server.ssrLoadModule("/src/modals/jobs_and_modals.test.ts");
} finally {
  await server.close();
}
