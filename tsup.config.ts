import { defineConfig } from "tsup";

export default defineConfig({
  entry: ["src/index.ts"],
  format: ["esm", "cjs"],
  // tsup 8.5.1 always hands its d.ts step `baseUrl: "."`, even with none in
  // tsconfig.json, and TypeScript 6 fails the build on that deprecated option
  // (TS5101). Silenced here rather than in tsconfig.json so it applies only to
  // tsup's d.ts compile, where the deprecated option is tsup's own, and never to
  // `npm run typecheck`.
  dts: { compilerOptions: { ignoreDeprecations: "6.0" } },
  sourcemap: true,
  clean: true,
  minify: false,
  treeshake: true,
  target: "es2022",
  outExtension({ format }) {
    return { js: format === "cjs" ? ".cjs" : ".js" };
  },
});
