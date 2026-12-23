import { beforeEach, vi } from "vitest";
import app from "../index.js";

type Json = Record<string, unknown>;

export const USER_ID = "did:privy:user";

const answers = new Map<string, () => Response>();
let clientIp = "";
let tests = 0;

/** One answer from Privy. The header keeps the SDK from waiting and retrying. */
export function reply(status: number, body: unknown): Response {
	return Response.json(body, { status, headers: { "x-should-retry": "false" } });
}

/**
 * Privy in memory, behind `fetch`. The real SDK runs on top of it, so tests see
 * the errors it really raises, and nothing reaches the network.
 */
export const privy = {
	/** The signed-in user's custom metadata. */
	metadata: {} as Json,
	requests: [] as { route: string; body: Json }[],

	/** Replaces the usual answer to one route, such as "GET /v1/wallets/funded". */
	on(route: string, answer: () => Response) {
		answers.set(route, answer);
	},

	/** What was created or overwritten at Privy, by route. */
	changes(): string[] {
		return this.requests
			.map(({ route }) => route)
			.filter((route) => /^PATCH |^POST \/v1\/wallets$|\/custom_metadata$/.test(route));
	},
};

/** Privy's own answer to the rules it does not take, as seen on 2026-12-23. */
function refusedRules(rules: { method: string; conditions: { operator: string }[] }[]) {
	const typedData = rules.filter(({ method }) => method === "eth_signTypedData_v4");
	if (typedData.some(({ conditions }) => conditions.length === 0)) {
		return "The 'eth_signTypedData_v4' method must have at least one condition";
	}
	if (typedData.some(({ conditions }) => conditions.some(({ operator }) => operator !== "eq"))) {
		return "Operator is not supported for the 'chainId' field. Supported operators: eq";
	}
	return undefined;
}

function usualAnswer(route: string, body: Json): Response {
	const [, walletId, rpc] = /^\w+ \/v1\/wallets\/([\w-]+)(\/rpc)?$/.exec(route) ?? [];
	if (rpc) return reply(200, { data: { signature: "0xsig", signed_transaction: "0xsigned" } });
	if (walletId) {
		return reply(200, {
			id: walletId,
			address: `0x${walletId}`,
			owner_id: null,
			policy_ids: ["policy"],
		});
	}

	switch (route) {
		case "POST /api/v1/passwordless/init":
			return reply(200, {});
		case "POST /api/v1/passwordless/authenticate":
			return reply(200, { user: { id: USER_ID }, privy_access_token: "token" });
		case "POST /v1/users/email/address":
			return reply(200, { id: USER_ID, custom_metadata: privy.metadata });
		case `POST /v1/users/${USER_ID}/custom_metadata`:
			privy.metadata = body.custom_metadata as Json;
			return reply(200, { id: USER_ID, custom_metadata: privy.metadata });
		case "POST /v1/policies": {
			const error = refusedRules(body.rules as Parameters<typeof refusedRules>[0]);
			return error
				? reply(400, { error, code: "invalid_policy_format" })
				: reply(200, { id: "policy" });
		}
		case "POST /v1/wallets":
			return reply(200, {
				id: "new",
				address: "0xnew",
				owner_id: null,
				policy_ids: body.policy_ids,
			});
		default:
			return reply(501, { error: `The test has no answer for ${route}` });
	}
}

vi.stubGlobal("fetch", async (url: string, init: RequestInit = {}) => {
	const route = `${init.method ?? "GET"} ${new URL(url).pathname}`;
	const body = typeof init.body === "string" ? (JSON.parse(init.body) as Json) : {};
	privy.requests.push({ route, body });
	return answers.get(route)?.() ?? usualAnswer(route, body);
});

beforeEach(() => {
	answers.clear();
	privy.metadata = {};
	privy.requests = [];
	// The limiters live as long as the app does, so each test is a new client.
	clientIp = `10.0.0.${++tests}`;
});

/** Sends a request to the server; a string body goes out as it is. */
export async function post(
	path: string,
	body: unknown,
	{ ip = clientIp, token }: { ip?: string; token?: string } = {}
) {
	const text = typeof body === "string" ? body : JSON.stringify(body);
	const res = await app.request(path, {
		method: "POST",
		headers: {
			"Content-Type": "application/json",
			"Content-Length": String(Buffer.byteLength(text)),
			"X-Forwarded-For": ip,
			...(token && { Authorization: `Bearer ${token}` }),
		},
		body: text,
	});
	return {
		status: res.status,
		body: (await res.json()) as Json & { error?: { code: string; message: string } },
	};
}
