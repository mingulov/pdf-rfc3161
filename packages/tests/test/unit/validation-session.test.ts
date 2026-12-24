import * as pkijs from "pkijs";
import { describe, expect, it } from "vitest";
import { ValidationSession } from "../../../core/src/pki/validation-session.js";
import { TimestampErrorCode } from "../../../core/src/types.js";

// Evidence and verdicts are covered by validation-session-evidence.test.ts.
describe("ValidationSession order of calls", () => {
    it("returns nothing when nothing was queued", async () => {
        await expect(new ValidationSession().validateAll()).resolves.toEqual([]);
    });

    it("refuses certificates once validation has started", async () => {
        const session = new ValidationSession();
        const validation = session.validateAll();
        expect(() => {
            session.queueCertificate(new pkijs.Certificate());
        }).toThrow(expect.objectContaining({ code: TimestampErrorCode.STATE_ERROR }));
        await validation;
    });

    it("refuses a second validation", async () => {
        const session = new ValidationSession();
        await session.validateAll();
        await expect(session.validateAll()).rejects.toMatchObject({
            code: TimestampErrorCode.STATE_ERROR,
        });
    });
});
