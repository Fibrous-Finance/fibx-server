import { HTTPException } from "hono/http-exception";
import { config } from "./config.js";

export class ApiError extends Error {
	constructor(
		public readonly statusCode: number,
		message: string,
		public readonly code?: string
	) {
		super(message);
		this.name = "ApiError";
	}
}

export function errorResponse(error: unknown) {
	const isProduction = config.NODE_ENV === "production";

	if (error instanceof ApiError) {
		// 4xx messages are user-actionable and safe to return verbatim.
		// 5xx messages often wrap a Privy SDK error, so they can carry internal
		// endpoint names and request details — log those, don't ship them.
		// A 503 is the exception: its text is ours, and says to try again.
		const isServerError = error.statusCode >= 500;
		const isRedacted = isServerError && error.statusCode !== 503 && isProduction;

		if (isServerError) {
			console.error("[API_ERROR]", {
				code: error.code,
				status: error.statusCode,
				message: error.message,
			});
		}

		return {
			status: error.statusCode,
			body: {
				error: {
					code: error.code ?? "UNKNOWN_ERROR",
					message: isRedacted ? "Internal server error" : error.message,
				},
			},
		};
	}

	// A body Hono turned away before a schema saw it: not JSON, or too large.
	if (error instanceof HTTPException) {
		return {
			status: error.status,
			body: {
				error: {
					code: "VALIDATION_ERROR",
					message: error.message || "Request body is too large",
				},
			},
		};
	}

	// Log internal errors in production for observability
	if (error instanceof Error) {
		console.error("[INTERNAL_ERROR]", error.message, error.stack);
	} else {
		console.error("[INTERNAL_ERROR]", error);
	}

	const message = isProduction
		? "Internal server error"
		: error instanceof Error
			? error.message
			: String(error);

	return {
		status: 500,
		body: {
			error: {
				code: "INTERNAL_ERROR",
				message,
			},
		},
	};
}
