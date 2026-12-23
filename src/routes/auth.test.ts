import { beforeEach, describe, expect, it } from "vitest";
import { post, privy, reply, USER_ID } from "../test/server.js";

const email = "user@example.com";
const signIn = () => post("/auth/verify", { email, code: "123456" });

describe("signing in with a stored wallet", () => {
	beforeEach(() => {
		privy.metadata = { server_wallet_id: "funded", plan: "pro" };
	});

	it("returns that wallet", async () => {
		expect(await signIn()).toMatchObject({
			status: 200,
			body: { walletId: "funded", isExisting: true },
		});
		expect(privy.changes()).toEqual([]);
	});

	// A funded wallet was replaced by an empty one whenever Privy hiccuped here.
	it.each([
		["Privy is down", "GET /v1/wallets/funded", () => reply(503, { error: "Unavailable" })],
		["Privy does not answer", "GET /v1/wallets/funded", () => Response.error()],
		[
			"the failure merely mentions a 404",
			"GET /v1/wallets/funded",
			() => reply(502, { error: "upstream: 404 not found" }),
		],
		[
			"the user cannot be read",
			"POST /v1/users/email/address",
			() => reply(500, { error: "shard not found" }),
		],
	])("asks to try again, and changes nothing, when %s", async (_, route, answer) => {
		privy.on(route, answer);

		expect(await signIn()).toMatchObject({
			status: 503,
			body: { error: { code: "WALLET_LOOKUP_FAILED" } },
		});
		expect(privy.changes()).toEqual([]);
	});

	it("refuses, without making another, when Privy does not know the wallet", async () => {
		privy.on("GET /v1/wallets/funded", () => reply(404, { error: "Wallet not found" }));

		const { status, body } = await signIn();

		expect(status).toBe(409);
		expect(body.error?.code).toBe("WALLET_MISSING");
		expect(body.error?.message).not.toMatch(/funded|privy|metadata/i);
		expect(privy.changes()).toEqual([]);
	});

	// Privy can sign somebody in under another spelling of their address, and
	// then not find a user by the one they typed.
	it("does not overwrite metadata it could not read", async () => {
		privy.on("POST /v1/users/email/address", () => reply(404, { error: "User not found" }));

		expect(await signIn()).toMatchObject({
			status: 503,
			body: { error: { code: "WALLET_LOOKUP_FAILED" } },
		});
		expect(privy.metadata).toEqual({ server_wallet_id: "funded", plan: "pro" });
	});
});

describe("signing in with a wallet from before there was a policy", () => {
	beforeEach(() => {
		privy.metadata = { server_wallet_id: "old" };
		privy.on("GET /v1/wallets/old", () =>
			reply(200, { id: "old", address: "0xold", owner_id: null, policy_ids: [] })
		);
	});

	it("puts the policy on that wallet", async () => {
		expect(await signIn()).toMatchObject({
			status: 200,
			body: { walletId: "old", walletAddress: "0xold", isExisting: true },
		});
		expect(privy.changes()).toEqual(["PATCH /v1/wallets/old"]);
		expect(privy.requests.at(-1)?.body).toEqual({ policy_ids: ["policy"] });
	});

	it("signs in all the same when Privy does not take the policy", async () => {
		privy.on("PATCH /v1/wallets/old", () => reply(503, { error: "Unavailable" }));

		expect(await signIn()).toMatchObject({
			status: 200,
			body: { walletId: "old", isExisting: true },
		});
	});
});

describe("signing in for the first time", () => {
	it("stores a new wallet beside what the metadata already holds", async () => {
		privy.metadata = { plan: "pro" };

		expect(await signIn()).toMatchObject({
			status: 200,
			body: { walletId: "new", isExisting: false },
		});
		expect(privy.metadata).toEqual({ plan: "pro", server_wallet_id: "new" });
		expect(
			privy.requests.find(({ route }) => route === "POST /v1/wallets")?.body.policy_ids
		).toEqual(["policy"]);
	});

	it("keeps a wallet that another sign-in stored in the meantime", async () => {
		privy.on("POST /v1/wallets", () => {
			privy.metadata = { server_wallet_id: "stored-meanwhile" };
			return reply(200, { id: "late", address: "0xlate" });
		});

		expect((await signIn()).status).toBe(503);
		expect(privy.metadata).toEqual({ server_wallet_id: "stored-meanwhile" });
	});
});

// Signed in as "user@…", somebody Privy knows as "User@…" could be a new user to
// it, and get an empty wallet.
it("gives Privy the email address as it was typed", async () => {
	await post("/auth/verify", { email: "User@Example.com", code: "123456" });

	const asked = privy.requests.filter(({ route }) => /passwordless|email/.test(route));
	expect(asked.map(({ body }) => body.email ?? body.address)).toEqual(
		asked.map(() => "User@Example.com")
	);
	expect(asked.length).toBeGreaterThan(1);
});

// Typed as "User@…" on one day and "user@…" on the next, it is one user to Privy,
// who is found under one of the two only.
it("finds the user under the spelling that Privy answers with", async () => {
	privy.metadata = { server_wallet_id: "funded" };
	privy.on("POST /api/v1/passwordless/authenticate", () =>
		reply(200, {
			user: {
				id: USER_ID,
				linked_accounts: [
					{ type: "wallet", address: "0x1" },
					{ type: "email", address: email },
				],
			},
			privy_access_token: "token",
		})
	);

	expect(await post("/auth/verify", { email: "User@Example.com", code: "123456" })).toMatchObject(
		{ status: 200, body: { walletId: "funded", isExisting: true } }
	);
	expect(
		privy.requests.filter(({ route }) => route.endsWith("/address")).map(({ body }) => body)
	).toEqual([{ address: email }]);
});

describe("re-provisioning a wallet the server cannot sign with", () => {
	const wallet = (owner_id: string | null) => () =>
		reply(200, { id: "old", address: "0xold", owner_id, policy_ids: ["policy"] });

	it("replaces one that needs its owner's signature, and keeps its id", async () => {
		privy.metadata = { server_wallet_id: "old", previous_wallet_ids: "older", plan: "pro" };
		privy.on("GET /v1/wallets/old", wallet("owner"));
		privy.on("POST /v1/wallets/old/rpc", () =>
			reply(401, { error: "No valid authorization signatures were provided" })
		);

		expect(await signIn()).toMatchObject({
			status: 200,
			body: { walletId: "new", isExisting: false },
		});
		expect(privy.metadata).toEqual({
			server_wallet_id: "new",
			previous_wallet_ids: "older,old",
			plan: "pro",
		});
	});

	it.each([
		["Privy refuses the app, not the wallet", null, 401, { error: "Invalid app secret" }],
		["the request is blocked on the way", null, 403, { error: "Forbidden" }],
		["an outage mentions authorization", "owner", 500, { error: "authorization: 401" }],
		["the policy refuses", "owner", 400, { error: "Denied", code: "policy_violation" }],
	])("keeps the wallet when %s", async (_, owner, status, body) => {
		privy.metadata = { server_wallet_id: "old" };
		privy.on("GET /v1/wallets/old", wallet(owner));
		privy.on("POST /v1/wallets/old/rpc", () => reply(status, body));

		expect(await signIn()).toMatchObject({
			status: 200,
			body: { walletId: "old", isExisting: true },
		});
		expect(privy.changes()).toEqual([]);
	});
});

describe("rate limits", () => {
	it("does not let one person use up the tries of others behind the same IP", async () => {
		for (let i = 0; i < 5; i++) await post("/auth/login", { email });

		expect(await post("/auth/login", { email })).toMatchObject({
			status: 429,
			body: { error: { code: "RATE_LIMITED" } },
		});
		expect((await post("/auth/login", { email: "other@example.com" })).status).toBe(200);
		// Nor their own tries at entering the code, or anybody's from elsewhere.
		expect((await signIn()).status).toBe(200);
		expect((await post("/auth/login", { email }, { ip: "203.0.113.7" })).status).toBe(200);
	});

	it("stops guessing at a code after five tries, however the email is spelled", async () => {
		const guess = (spelling: string) =>
			post("/auth/verify", { email: spelling, code: "000000" });
		privy.on("POST /api/v1/passwordless/authenticate", () => reply(401, { error: "Invalid" }));

		for (const spelling of [email, "User@example.com", "USER@example.com", email, email]) {
			expect((await guess(spelling)).status).toBe(401);
		}
		expect((await guess("uSER@EXAMPLE.com")).status).toBe(429);
		expect(privy.requests).toHaveLength(5);
	});

	it("caps one IP over all the emails it tries", async () => {
		for (let i = 0; i < 30; i++) {
			expect((await post("/auth/login", { email: `user${i}@example.com` })).status).toBe(200);
		}
		expect((await post("/auth/login", { email: "one-more@example.com" })).status).toBe(429);
	});
});
