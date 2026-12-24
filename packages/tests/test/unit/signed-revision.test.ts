import { describe, expect, it } from "vitest";
import { assertTimestampByteRange } from "../../../core/src/pdf/signed-revision.js";

const latin1 = (text: string): Uint8Array => Uint8Array.from(text, (char) => char.charCodeAt(0));

const TOKEN = Uint8Array.of(0x30, 0x0a, 0xff, 0x00);

/** Checks a file made of `before`, the hex string and `signed`, followed by `after`. */
function check(signed: string, after = "", hex = "<300aFF00>", token = TOKEN): void {
    const before = "%PDF-1.4\n/Contents";
    const gapEnd = before.length + hex.length;
    assertTimestampByteRange(
        latin1(before + hex + signed + after),
        [0, before.length, gapEnd, signed.length],
        token
    );
}

describe("the end of the signed range", () => {
    it.each([
        ["%%EOF", "9 0 obj"],
        ["%%EOF", "\n9 0 obj"],
        ["%%EOF\n", "9 0 obj"],
        ["%%EOF \r\n\t\f\0", "9 0 obj"],
        [`%%EOF${"\n".repeat(1024)}`, "9 0 obj"],
    ])("can be an earlier end of the file: %j before %j", (signed: string, after: string) => {
        expect(() => {
            check(signed, after);
        }).not.toThrow();
    });

    it.each(["", "%%EO", "%%EOF\nx", "%%EOF 1 0 obj", "%%eof", `%%EOF${"\n".repeat(1025)}`])(
        "cannot be another place in the file: %j",
        (signed: string) => {
            expect(() => {
                check(signed, "\nmore");
            }).toThrow("endpoint");
        }
    );

    it("needs no end marker when it is the end of the file", () => {
        expect(() => {
            check(">>\nendobj");
        }).not.toThrow();
    });
});

describe("the gap in the signed range", () => {
    it.each(["<300aFF00>", "<30 0a\nFF\r\t00>", "<300aFF0>"])("may be written as %s", (hex: string) => {
        expect(() => {
            check("%%EOF", "", hex);
        }).not.toThrow();
    });

    it.each([
        ["other bytes", "<300aFF01>"],
        ["another high digit", "<310aFF00>"],
        ["fewer bytes", "<300aFF>"],
        ["more bytes", "<300aFF0000>"],
        ["half a byte more", "<300aFF000>"],
        ["something that is not a digit", "<300aFF00%>"],
        ["no opening bracket", " 300aFF00>"],
        ["no closing bracket", "<300aFF00 "],
        ["a dictionary around it", "<<300aFF00>>"],
        ["nothing between the brackets", "<>"],
    ])("cannot hold %s", (_: string, hex: string) => {
        expect(() => {
            check("%%EOF", "", hex);
        }).toThrow("gap");
    });

    it("cannot leave out a last digit that is not zero", () => {
        expect(() => {
            check("%%EOF", "", "<300aFF0>", Uint8Array.of(0x30, 0x0a, 0xff, 0x01));
        }).toThrow("gap");
    });
});
