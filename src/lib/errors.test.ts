import { expect, it, vi } from "vitest";
import { ApiError, errorResponse } from "./errors.js";

vi.mock("./config.js", () => ({ config: { NODE_ENV: "production" } }));

it("hides what a failure says in production, but not that a retry may work", () => {
	const message = (status: number) =>
		errorResponse(new ApiError(status, "text", "CODE")).body.error.message;

	expect(message(500)).toBe("Internal server error");
	expect(message(503)).toBe("text");
	expect(message(403)).toBe("text");
});
