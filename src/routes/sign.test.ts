import { beforeAll, describe, expect, it } from "vitest";
import { generateToken } from "../middleware/auth.js";
import { post, privy, reply, USER_ID } from "../test/server.js";

const walletId = "funded";
const transaction = { chain_id: "0x2105", to: "0x" + "ab".repeat(20), value: "0xde0b6b3a7640000" };
const typedData = {
	domain: { name: "Permit2", chainId: 8453 },
	types: { Permit: [{ name: "owner", type: "address" }] },
	primaryType: "Permit",
	message: { owner: "0x" + "11".repeat(20) },
};

let token: string;
beforeAll(async () => {
	token = await generateToken({ userId: USER_ID, walletId, walletAddress: "0xfunded" });
});

describe.each([
	["/sign/transaction", { walletId, transaction }, "SIGN_TX_FAILED"],
	["/sign/message", { walletId, message: "hello" }, "SIGN_MSG_FAILED"],
	["/sign/typed-data", { walletId, typedData }, "SIGN_TYPED_DATA_FAILED"],
])("%s", (path, body, failure) => {
	it("says so when the wallet's policy refuses", async () => {
		// The body Privy documents for POST /v1/wallets/{wallet_id}/rpc.
		privy.on("POST /v1/wallets/funded/rpc", () =>
			reply(400, {
				error: "RPC request denied due to policy violation",
				code: "policy_violation",
			})
		);

		const res = await post(path, body, { token });

		expect(res.status).toBe(403);
		expect(res.body.error?.code).toBe("POLICY_DENIED");
		expect(res.body.error?.message).toMatch(/nothing was signed.*smaller amount/i);
	});

	it.each([
		["another refusal", { error: "Not a policy violation", code: "invalid_data" }],
		["an answer that is no object", "policy_violation"],
	])("does not blame the policy for %s", async (_, answer) => {
		privy.on("POST /v1/wallets/funded/rpc", () => reply(400, answer));

		expect(await post(path, body, { token })).toMatchObject({
			status: 500,
			body: { error: { code: failure } },
		});
	});
});

// Privy's policy matches the chain of typed data only when it is a number.
it.each([8453, "0x2105"])(
	"sends typed data for chain %s in the form Privy expects",
	async (chainId) => {
		const { primaryType, domain, ...rest } = typedData;
		const sent = { ...typedData, domain: { ...domain, chainId } };

		expect(await post("/sign/typed-data", { walletId, typedData: sent }, { token })).toEqual({
			status: 200,
			body: { signature: "0xsig" },
		});
		expect(privy.requests[0].body.params).toEqual({
			typed_data: { ...rest, domain, primary_type: primaryType },
		});
	}
);
