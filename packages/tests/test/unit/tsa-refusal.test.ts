import * as asn1js from "asn1js";
import { describe, expect, it } from "vitest";
import { parseTimestampResponse, TimestampErrorCode } from "pdf-rfc3161";

/** A TimeStampResp without a token. `failBit` is a PKIFailureInfo bit number. */
function refusal(status: number, texts: string[], failBit?: number): Uint8Array {
    const info: asn1js.BaseBlock[] = [new asn1js.Integer({ value: status })];
    if (texts.length > 0) {
        info.push(
            new asn1js.Sequence({ value: texts.map((value) => new asn1js.Utf8String({ value })) })
        );
    }
    if (failBit !== undefined) {
        const bits = new Uint8Array((failBit >> 3) + 1);
        bits[failBit >> 3] = 0x80 >> (failBit & 7);
        info.push(new asn1js.BitString({ valueHex: bits.buffer, unusedBits: 7 - (failBit & 7) }));
    }
    const response = new asn1js.Sequence({ value: [new asn1js.Sequence({ value: info })] });
    return new Uint8Array(response.toBER());
}

function messageOf(response: Uint8Array): string {
    try {
        parseTimestampResponse(response);
    } catch (error) {
        expect(error).toMatchObject({ code: TimestampErrorCode.TSA_ERROR });
        return (error as Error).message;
    }
    throw new Error("The refusal was accepted");
}

describe("a TSA that refuses a request", () => {
    it.each<[string, Uint8Array, string]>([
        [
            "its text",
            refusal(2, ["Monthly quota of 100 timestamps used up"]),
            "TSA rejected request: Monthly quota of 100 timestamps used up",
        ],
        ["the failure code", refusal(2, [], 15), "TSA rejected request (unacceptedPolicy)"],
        [
            "both",
            refusal(2, ["SHA-512 is not supported", "Use SHA-256"], 0),
            "TSA rejected request: SHA-512 is not supported; Use SHA-256 (badAlg)",
        ],
        ["an unknown failure code", refusal(2, [], 9), "TSA rejected request (failure bit 9)"],
        ["neither, when there is none", refusal(2, []), "TSA rejected request"],
        [
            "its text with another status",
            refusal(3, ["Please wait"]),
            "TSA returned non-granted status 3: Please wait",
        ],
    ])("shows %s", (_name, response, expected) => {
        expect(messageOf(response)).toBe(expected);
    });

    it("cannot send control characters or endless text", () => {
        const message = messageOf(refusal(2, [`a\u001b[2K\r\nb${"x".repeat(5000)}`]));
        expect(message).toMatch(/^TSA rejected request: a \[2K {1,2}bx{100,}\.\.\.$/);
        expect(message.length).toBeLessThan(600);
    });
});
