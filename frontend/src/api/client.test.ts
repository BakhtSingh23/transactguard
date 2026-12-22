import { describe, expect, it } from "vitest";
import { ApiError, queryString } from "./client";

describe("queryString", () => {
  it("builds a query string", () => {
    expect(queryString({ status: "captured", limit: 25 })).toBe("?status=captured&limit=25");
  });

  it("skips empty values", () => {
    expect(queryString({ status: "", cursor: null, limit: undefined })).toBe("");
  });

  it("encodes values", () => {
    expect(queryString({ q: "a b&c" })).toBe("?q=a+b%26c");
  });
});

describe("ApiError", () => {
  it("carries the envelope fields", () => {
    const error = new ApiError(409, "invalid_state_transition", "Cannot capture.", "req-1");
    expect(error.status).toBe(409);
    expect(error.code).toBe("invalid_state_transition");
    expect(error.requestId).toBe("req-1");
    expect(error.message).toBe("Cannot capture.");
  });
});
