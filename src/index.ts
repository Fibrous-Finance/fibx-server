import { Hono } from "hono";
import { cors } from "hono/cors";
import { logger } from "hono/logger";
import { bodyLimit } from "hono/body-limit";
import { secureHeaders } from "hono/secure-headers";
import { requestId } from "hono/request-id";
import { errorResponse } from "./lib/errors.js";
import { config } from "./lib/config.js";
import pkg from "../package.json" with { type: "json" };
import authRoutes from "./routes/auth.js";
import walletRoutes from "./routes/wallet.js";
import signRoutes from "./routes/sign.js";

const app = new Hono();

app.use("*", requestId());
app.use("*", logger());
app.use("*", secureHeaders());
app.use("*", bodyLimit({ maxSize: 1024 * 1024 }));

// Read via the validated config rather than process.env so every env access
// goes through one schema.
const allowedOrigins = config.ALLOWED_ORIGINS
	? config.ALLOWED_ORIGINS.split(",")
			.map((o) => o.trim())
			.filter(Boolean)
	: [];

app.use(
	"*",
	cors({
		origin: (origin) => {
			if (!origin) return "*";
			if (allowedOrigins.includes(origin)) return origin;
			return "";
		},
		allowMethods: ["GET", "POST", "OPTIONS"],
		allowHeaders: ["Content-Type", "Authorization"],
	})
);

app.route("/auth", authRoutes);
app.route("/wallet", walletRoutes);
app.route("/sign", signRoutes);

app.get("/", (c) => {
	return c.json({
		name: "fibx-server",
		version: pkg.version,
		status: "ok",
	});
});

app.get("/health", (c) => {
	return c.json({ status: "ok" });
});

app.onError((err, c) => {
	const { status, body } = errorResponse(err);
	return c.json(body, status as 400 | 401 | 403 | 500);
});

app.notFound((c) => {
	return c.json(
		{
			error: {
				code: "NOT_FOUND",
				message: `Route ${c.req.method} ${c.req.path} not found`,
			},
		},
		404
	);
});

const port = Number(process.env.PORT) || 3001;

// Export the Hono app for serverless environments (Vercel, Cloudflare, etc.)
export default app;

// explicit start for standalone environments (Docker, VPS) or Development
// If NODE_ENV is not set, we assume development/local usage and run the server.
if (
	!process.env.NODE_ENV ||
	process.env.NODE_ENV === "production" ||
	process.env.NODE_ENV === "development"
) {
	const { serve } = await import("@hono/node-server");

	serve({ fetch: app.fetch, port, hostname: "0.0.0.0" }, (info: { port: number }) => {
		console.log(`fibx-server running at http://localhost:${info.port}`);
	});
}
