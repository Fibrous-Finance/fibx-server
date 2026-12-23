import { expect, it } from "vitest";
import { post, privy } from "../test/server.js";

it.each([
	["a bad field", { email: "nope", code: "123456" }, 400, "email: Invalid email address"],
	[
		"several bad fields",
		{ email: "nope", code: "12a4" },
		400,
		"email: Invalid email address; code: OTP code must be numeric",
	],
	["a body that is not JSON", "{ not json", 400, "Malformed JSON in request body"],
	["a body over the limit", "x".repeat(1024 * 1024 + 1), 413, "Request body is too large"],
])("answers %s with one readable message", async (_, body, status, message) => {
	expect(await post("/auth/verify", body)).toEqual({
		status,
		body: { error: { code: "VALIDATION_ERROR", message } },
	});
	expect(privy.requests).toEqual([]);
});
