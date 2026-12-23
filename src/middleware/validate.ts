import { zValidator } from "@hono/zod-validator";
import type { z } from "zod";
import { ApiError } from "../lib/errors.js";

/**
 * Validates a JSON body. A refusal goes through the error handler like any
 * other, as one sentence naming each field, rather than as zod's issue list.
 */
export function validateJson<T extends z.ZodType>(schema: T) {
	return zValidator("json", schema, (result) => {
		if (result.success) return;

		const message = result.error.issues
			.map((issue) => [issue.path.join("."), issue.message].filter(Boolean).join(": "))
			.join("; ");
		throw new ApiError(400, message, "VALIDATION_ERROR");
	});
}
