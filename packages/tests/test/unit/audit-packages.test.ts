import { describe, expect, it } from "vitest";
import { packageProblems, type PackedPackage } from "../../scripts/audit-packages.js";

const VERSION = "1.2.3";

const core = (): PackedPackage => ({
    entries: [
        "package/LICENSE",
        "package/README.md",
        "package/package.json",
        "package/dist/index.js",
        "package/dist/index.cjs",
        "package/dist/index.d.ts",
        "package/dist/index.d.cts",
        "package/dist/types-Ab_3-x9Z.d.ts",
        "package/dist/chunk-ABCDEFGH.js",
    ],
    manifest: {
        name: "pdf-rfc3161",
        version: VERSION,
        main: "./dist/index.cjs",
        exports: {
            ".": {
                import: { types: "./dist/index.d.ts", default: "./dist/index.js" },
                require: { types: "./dist/index.d.cts", default: "./dist/index.cjs" },
            },
            "./package.json": "./package.json",
        },
        dependencies: { asn1js: "^4.1.0", "pdf-lib-incremental-save": "1.17.4" },
    },
});

const cli = (): PackedPackage => ({
    entries: [
        "package/dist/cli.cjs",
        "package/LICENSE",
        "package/package.json",
        "package/README.md",
    ],
    manifest: {
        name: "pdf-rfc3161-cli",
        version: VERSION,
        dependencies: { commander: "^15.0.0", "pdf-rfc3161": VERSION },
    },
});

describe("check of the packages before they are published", () => {
    it("accepts complete packages, whatever their number of chunks", () => {
        expect(packageProblems(core(), cli(), VERSION)).toEqual([]);
        const split = core();
        split.entries.push("package/dist/chunk-IJKLMNOP.cjs");
        expect(packageProblems(split, cli(), VERSION)).toEqual([]);
    });

    it.each(["package/dist/index.d.cts", "package/LICENSE", "package/package.json"])(
        "reports the missing file %s",
        (file) => {
            const broken = core();
            broken.entries = broken.entries.filter((entry) => entry !== file);
            expect(packageProblems(broken, cli(), VERSION)).toEqual([
                `pdf-rfc3161: ${file} is missing`,
            ]);
        }
    );

    it.each(["package/.env", "package/dist/index.js.map", "package/src/index.ts"])(
        "reports the unexpected file %s",
        (file) => {
            const brokenCore = core();
            brokenCore.entries.push(file);
            const brokenCli = cli();
            brokenCli.entries.push(file);
            expect(packageProblems(brokenCore, brokenCli, VERSION)).toEqual([
                `pdf-rfc3161: ${file} is unexpected`,
                `pdf-rfc3161-cli: ${file} is unexpected`,
            ]);
        }
    );

    // A package that points to a file on the build machine passed the old check.
    it.each([
        "file:/tmp/pdf-lib.tgz",
        "workspace:*",
        "https://example.com/pdf-lib.tgz",
        "github:user/pdf-lib",
        "*",
        "latest",
        ">=1.0.0",
    ])("reports the dependency version %s", (spec) => {
        for (const kind of ["dependencies", "optionalDependencies", "peerDependencies"] as const) {
            const broken = core();
            broken.manifest[kind] = { "pdf-lib": spec };
            expect(packageProblems(broken, cli(), VERSION)).toEqual([
                `pdf-rfc3161: dependency pdf-lib is not a plain version: ${spec}`,
            ]);
        }
    });

    it("reports a wrong name or version", () => {
        const wrong = core();
        wrong.manifest.name = "other";
        expect(packageProblems(wrong, cli(), VERSION)).toEqual([
            "pdf-rfc3161: the package is named other",
        ]);
        expect(packageProblems(core(), cli(), "1.2.4")).toEqual([
            "pdf-rfc3161: version 1.2.3 instead of 1.2.4",
            "pdf-rfc3161-cli: version 1.2.3 instead of 1.2.4",
            "pdf-rfc3161-cli: needs pdf-rfc3161 1.2.3 instead of 1.2.4",
        ]);
    });

    it("reports a CLI that accepts other versions of the library", () => {
        const loose = cli();
        loose.manifest.dependencies = { "pdf-rfc3161": `^${VERSION}` };
        expect(packageProblems(core(), loose, VERSION)).toEqual([
            "pdf-rfc3161-cli: needs pdf-rfc3161 ^1.2.3 instead of 1.2.3",
        ]);
    });
});
