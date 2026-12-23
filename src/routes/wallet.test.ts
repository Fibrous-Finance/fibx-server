import { beforeAll, expect, it } from "vitest";
import { generateToken } from "../middleware/auth.js";
import { post, privy, reply, USER_ID } from "../test/server.js";

let token: string;
beforeAll(async () => {
	token = await generateToken({
		userId: USER_ID,
		walletId: "funded",
		walletAddress: "0xfunded",
	});
});

it("/wallet/create does not replace a wallet Privy cannot find", async () => {
	privy.on("GET /v1/wallets/funded", () => reply(404, { error: "Wallet not found" }));

	expect(await post("/wallet/create", {}, { token })).toMatchObject({
		status: 409,
		body: { error: { code: "WALLET_MISSING" } },
	});
	expect(privy.changes()).toEqual([]);
});

it("/wallet/find finds the caller's own wallet", async () => {
	privy.metadata = { server_wallet_id: "funded" };

	expect(await post("/wallet/find", { email: "user@example.com" }, { token })).toEqual({
		status: 200,
		body: { wallet: { id: "funded", address: "0xfunded" } },
	});
});

it("/wallet/find says nothing about somebody else's wallet, not even that it is missing", async () => {
	privy.metadata = { server_wallet_id: "theirs" };
	privy.on("GET /v1/wallets/theirs", () => reply(404, { error: "Wallet not found" }));

	expect(await post("/wallet/find", { email: "other@example.com" }, { token })).toEqual({
		status: 200,
		body: { wallet: null },
	});
});
