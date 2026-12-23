import { Hono } from "hono";
import { loginSchema, verifySchema } from "../lib/validation.js";
import {
	sendOtp,
	verifyOtp,
	findExistingWallet,
	attachMissingPolicy,
	createAgentWallet,
	saveWalletIdToUser,
	testWalletAccess,
} from "../services/privy.js";
import { generateToken } from "../middleware/auth.js";
import { getClientIp, rateLimit } from "../middleware/rate-limit.js";
import { validateJson } from "../middleware/validate.js";

const auth = new Hono();

// Each route gets its own pair, so asking for a code does not use up the tries
// at entering it.

// Many people can share one IP — the Telegram bot signs all its users in from
// a single one — so this only stops a flood.
const limitPerIp = () => rateLimit({ maxRequests: 30, windowMs: 60_000 });

// One email address from one IP. On /verify this is what bounds guessing a code.
// The IP is part of the key so nobody can use up the tries of someone elsewhere.
const limitPerEmail = () =>
	rateLimit<{ out: { json: { email: string } } }>({
		maxRequests: 5,
		windowMs: 60_000,
		keyFn: (c) => `${c.req.valid("json").email.toLowerCase()} ${getClientIp(c)}`,
	});

auth.post("/login", limitPerIp(), validateJson(loginSchema), limitPerEmail(), async (c) => {
	const { email } = c.req.valid("json");

	await sendOtp(email);

	return c.json({
		success: true,
		message: "OTP sent successfully",
	});
});

auth.post("/verify", limitPerIp(), validateJson(verifySchema), limitPerEmail(), async (c) => {
	const { email: typed, code } = c.req.valid("json");

	const { userId, email } = await verifyOtp(typed, code);

	let wallet = await findExistingWallet(email);
	let isExisting = true;

	if (wallet) {
		// Verify the wallet is accessible (not user-owned requiring authorization)
		const accessible = await testWalletAccess(wallet.id);
		if (accessible) {
			await attachMissingPolicy(wallet);
		} else {
			// Existing wallet is user-owned — create a new app-managed one
			const oldWalletId = wallet.id;
			console.warn("[WALLET_REPROVISION]", {
				email,
				oldWalletId,
				reason: "Wallet requires owner authorization, re-provisioning as app-managed",
			});
			wallet = await createAgentWallet();
			await saveWalletIdToUser(email, wallet.id, oldWalletId);
			isExisting = false;
		}
	} else {
		wallet = await createAgentWallet();
		await saveWalletIdToUser(email, wallet.id);
		isExisting = false;
	}

	const token = await generateToken({
		userId,
		walletId: wallet.id,
		walletAddress: wallet.address,
	});

	return c.json({
		userId,
		walletId: wallet.id,
		walletAddress: wallet.address,
		token,
		isExisting,
	});
});

export default auth;
