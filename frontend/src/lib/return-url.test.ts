// @ts-expect-error -- bun:test is supplied by the Bun runtime, not the app's TypeScript dependencies.
import { describe, expect, test } from "bun:test";
import { safeReturnUrl } from "./return-url";

describe("safeReturnUrl", () => {
  test("keeps a same-origin relative run URL", () => {
    expect(safeReturnUrl("/?run=20261222-010203-abcd")).toBe("/?run=20261222-010203-abcd");
  });

  test("falls back to home for missing or external destinations", () => {
    for (const value of [null, undefined, "", "https://evil.test", "//evil.test", "javascript:alert(1)", "/\\evil.test", "/\t/proofpatch.invalid"]) {
      expect(safeReturnUrl(value)).toBe("/");
    }
  });
});
