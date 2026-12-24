import { defineConfig } from "tsup";

export default defineConfig({
    entry: {
        index: "src/index.ts",
        advanced: "src/advanced.ts",
        internals: "src/internals.ts",
        "rfcs/rfc5544": "src/rfcs/rfc5544.ts",
        "rfcs/rfc8933": "src/rfcs/rfc8933.ts",
    },
    format: ["esm", "cjs"],
    dts: {
        // Methods marked @internal are not in the types.
        compilerOptions: { ignoreDeprecations: "6.0", stripInternal: true },
    },
    clean: true,
    sourcemap: false,
    target: "es2022",
    minify: false,
    // One copy of every class and of the logger for all entry points.
    splitting: true,
    treeshake: true,
});
