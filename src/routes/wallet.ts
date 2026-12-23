import { Hono } from "hono";
import { findWalletSchema, createWalletSchema } from "../lib/validation.js";
import { findUserByEmail, getWalletById } from "../services/privy.js";
import { authMiddleware, type JwtPayload } from "../middleware/auth.js";
import { rateLimit } from "../middleware/rate-limit.js";
import { validateJson } from "../middleware/validate.js";

type Variables = { jwtPayload: JwtPayload };

const wallet = new Hono<{ Variables: Variables }>();

wallet.use("/*", authMiddleware);

// Every call reaches Privy's API — cap it rather than leaving it unbounded.
const walletRateLimit = rateLimit({ maxRequests: 5, windowMs: 60_000 });

wallet.post("/find", validateJson(findWalletSchema), async (c) => {
	const { email } = c.req.valid("json");
	const { walletId } = c.get("jwtPayload");

	// Compared before the wallet is read: an error about somebody else's wallet
	// would tell the caller about them too.
	const user = await findUserByEmail(email);
	if (user?.custom_metadata?.server_wallet_id !== walletId) {
		return c.json({ wallet: null });
	}

	return c.json({ wallet: await getWalletById(walletId) });
});

wallet.post("/create", walletRateLimit, validateJson(createWalletSchema), async (c) => {
	// Login provisions the wallet, so a token always names one. When Privy cannot
	// find it this fails, as a login does: a second wallet would orphan the first
	// one, and any funds in it, while nothing maps back to it.
	const existing = await getWalletById(c.get("jwtPayload").walletId);
	return c.json({ wallet: existing, created: false });
});

export default wallet;
