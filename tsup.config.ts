import { defineConfig } from "tsup";

export default defineConfig({
  entry: ["src/index.ts", "src/mcp-bin.ts", "src/http.ts"],
  format: ["esm"],
  target: "node20",
  outDir: "dist",
  clean: true,
  sourcemap: true,
  dts: true,
  // Bundled dev dependency: the kit is pinned by commit and not published at runtime.
  noExternal: ["@lidless-labs/effect-operator-kit"],
  banner: {
    js: "#!/usr/bin/env node",
  },
});
