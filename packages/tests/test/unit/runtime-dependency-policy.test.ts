// What our users install must be what we tested: registry versions only, no workspace override
// of a runtime package, and every peer dependency of a runtime dependency declared by us.
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

interface Manifest {
    dependencies?: Record<string, string>;
    peerDependencies?: Record<string, string>;
    peerDependenciesMeta?: Record<string, { optional?: boolean }>;
}
const path = (relative: string): string => fileURLToPath(new URL(relative, import.meta.url));
const read = (file: string): Manifest => JSON.parse(readFileSync(file, "utf8")) as Manifest;
const packages = { core: "../../../core/package.json", cli: "../../../cli/package.json" };

function manifestOf(name: string, from: string): Manifest {
    const paths = createRequire(from).resolve.paths(name) ?? [];
    for (const directory of paths) {
        try {
            return read(`${directory}/${name}/package.json`);
        } catch {
            // not in this directory
        }
    }
    throw new Error(`${name} is not installed`);
}

describe.each(Object.entries(packages))("runtime dependencies of %s", (_name, relative) => {
    const file = path(relative);
    const own = read(file).dependencies ?? {};
    const external = Object.entries(own).filter(([, spec]) => !spec.startsWith("workspace:"));

    it("are registry versions", () => {
        expect(external.filter(([, spec]) => !/^[~^]?\d+\.\d+\.\d+$/.test(spec))).toEqual([]);
    });

    it("declare every required peer dependency", () => {
        const missing = external.flatMap(([name]) => {
            const { peerDependencies = {}, peerDependenciesMeta = {} } = manifestOf(name, file);
            return Object.keys(peerDependencies)
                .filter((peer) => peerDependenciesMeta[peer]?.optional !== true && !(peer in own))
                .map((peer) => `${name} needs ${peer}`);
        });
        expect(missing).toEqual([]);
    });

    it("are not replaced by a workspace override", () => {
        const names = new Set(external.map(([name]) => name));
        for (const name of [...names])
            for (const child of Object.keys(manifestOf(name, file).dependencies ?? {}))
                names.add(child);
        const workspace = readFileSync(path("../../../../pnpm-workspace.yaml"), "utf8");
        const block = /^overrides:\n((?: .*\n|\n)*)/m.exec(workspace)?.[1] ?? "";
        const overridden = [...block.matchAll(/^ {2}'?(@?[^@':\s]+)(?:@[^':]*)?'?:/gm)].map(
            (m) => m[1]
        );
        // Every entry must be recognized, or this test would check nothing.
        expect(overridden).toHaveLength(block.match(/^ {2}[^\s#]/gm)?.length ?? 0);
        expect(overridden.filter((name) => names.has(name ?? ""))).toEqual([]);
    });
});
