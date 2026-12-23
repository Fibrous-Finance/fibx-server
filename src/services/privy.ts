import { APIError as PrivyError, PrivyClient, type User, type Wallet } from "@privy-io/node";
import { ApiError } from "../lib/errors.js";
import type { TypedData } from "../lib/validation.js";
import { ensureWalletPolicy } from "./policy.js";
import { config } from "../lib/config.js";

let privyInstance: PrivyClient | null = null;

export function getPrivyClient(): PrivyClient {
	if (privyInstance) return privyInstance;

	privyInstance = new PrivyClient({
		appId: config.PRIVY_APP_ID,
		appSecret: config.PRIVY_APP_SECRET,
	});
	return privyInstance;
}

export async function sendOtp(email: string): Promise<void> {
	const { PRIVY_APP_ID, PRIVY_APP_SECRET } = config;
	const credentials = Buffer.from(`${PRIVY_APP_ID}:${PRIVY_APP_SECRET}`).toString("base64");

	const res = await fetch("https://auth.privy.io/api/v1/passwordless/init", {
		method: "POST",
		headers: {
			"Content-Type": "application/json",
			Authorization: `Basic ${credentials}`,
			"privy-app-id": PRIVY_APP_ID,
			Origin: config.PUBLIC_URL || `http://localhost:${config.PORT}`,
		},
		body: JSON.stringify({ email }),
	});

	if (!res.ok) {
		const body = await res.text().catch(() => "");
		console.error("[OTP_INIT_FAILED]", { status: res.status, body });
		throw new ApiError(res.status, "Failed to send OTP. Please try again.", "OTP_INIT_FAILED");
	}
}

/**
 * `email` is the address as Privy has it on the user, which can be spelled in other
 * letter case than the one typed. Looked up under a spelling Privy does not have,
 * somebody with a wallet is a new user.
 */
export async function verifyOtp(
	email: string,
	code: string
): Promise<{ userId: string; userToken: string; email: string }> {
	const { PRIVY_APP_ID, PRIVY_APP_SECRET } = config;
	const credentials = Buffer.from(`${PRIVY_APP_ID}:${PRIVY_APP_SECRET}`).toString("base64");

	const res = await fetch("https://auth.privy.io/api/v1/passwordless/authenticate", {
		method: "POST",
		headers: {
			"Content-Type": "application/json",
			Authorization: `Basic ${credentials}`,
			"privy-app-id": PRIVY_APP_ID,
			Origin: config.PUBLIC_URL || `http://localhost:${config.PORT}`,
		},
		body: JSON.stringify({ email, code }),
	});

	if (!res.ok) {
		const body = await res.text().catch(() => "");
		console.error("[OTP_VERIFY_FAILED]", { status: res.status, body });

		const message = res.status === 401 ? "Invalid OTP code" : "OTP verification failed";
		throw new ApiError(res.status, message, "OTP_VERIFY_FAILED");
	}

	const data = (await res.json()) as {
		user: { id: string; linked_accounts?: { type: string; address?: string }[] };
		privy_access_token: string;
	};

	if (!data.user?.id) {
		throw new ApiError(500, "Invalid response from auth provider", "OTP_VERIFY_FAILED");
	}

	const known = data.user.linked_accounts?.find(({ type }) => type === "email")?.address;
	return {
		userId: data.user.id,
		userToken: data.privy_access_token,
		email: known ?? email,
	};
}

/** The status Privy answered with, or undefined when no answer came back. */
function privyStatus(error: unknown): number | undefined {
	return error instanceof PrivyError ? error.status : undefined;
}

/**
 * For any lookup that did not give an answer. The user may well have a wallet
 * with funds in it, so the request has to end here: carrying on as if there
 * were none is how that wallet gets replaced by an empty one.
 */
function walletLookupFailed(details: Record<string, unknown>, error: unknown): ApiError {
	const msg = error instanceof Error ? error.message : String(error);
	console.error("[WALLET_LOOKUP_FAILED]", { ...details, error: msg });
	return new ApiError(
		503,
		"Your wallet could not be read just now. Nothing was changed. Try again in a minute, with a new code if you are signing in.",
		"WALLET_LOOKUP_FAILED"
	);
}

/** The Privy user with this email address, or null when there is none. */
export async function findUserByEmail(email: string): Promise<User | null> {
	try {
		return await getPrivyClient().users().getByEmailAddress({ address: email });
	} catch (error) {
		if (privyStatus(error) === 404) return null;
		throw walletLookupFailed({ email }, error);
	}
}

/**
 * The wallet stored for this user, or null when none ever was. A stored wallet
 * that cannot be read is an error, never null: the caller creates one on null.
 */
export async function findExistingWallet(email: string): Promise<Wallet | null> {
	const user = await findUserByEmail(email);
	const walletId = user?.custom_metadata?.server_wallet_id as string | undefined;
	return walletId ? readWallet(walletId) : null;
}

/**
 * Privy also answers 404 for an archived wallet, which keeps its keys and its
 * funds and can be restored, so "not found" is no reason to make another one.
 * https://docs.privy.io/wallets/wallets/archive-a-wallet
 */
async function readWallet(walletId: string): Promise<Wallet> {
	try {
		return await getPrivyClient().wallets().get(walletId);
	} catch (error) {
		if (privyStatus(error) !== 404) throw walletLookupFailed({ walletId }, error);

		console.error("[WALLET_MISSING]", { walletId });
		throw new ApiError(
			409,
			"The wallet on this account could not be found. It was not replaced, because it may still hold funds. Ask the operator of this fibx-server to restore it; signing in again will not help.",
			"WALLET_MISSING"
		);
	}
}

export async function getWalletById(walletId: string): Promise<{ id: string; address: string }> {
	const { id, address } = await readWallet(walletId);
	return { id, address };
}

export async function createAgentWallet(): Promise<Wallet> {
	const privy = getPrivyClient();

	// Resolve the policy before creation so the wallet is attached to one from
	// the start. The attached rules are evaluated at signing time, but the app
	// credentials remain the wallet/policy administration trust boundary.
	const policyId = await ensureWalletPolicy();

	try {
		return await privy.wallets().create({
			chain_type: "ethereum",
			policy_ids: [policyId],
		});
	} catch (error) {
		const msg = error instanceof Error ? error.message : String(error);
		console.error("[WALLET_CREATE_FAILED]", { error: msg });
		throw new ApiError(500, "Failed to create wallet", "WALLET_CREATE_FAILED");
	}
}

/**
 * Older wallets were made without a policy. One that cannot get it now is signed
 * in all the same: refusing would keep somebody from their funds over a limit
 * they never had, and the next login tries again.
 */
export async function attachMissingPolicy({ id, policy_ids }: Wallet): Promise<void> {
	if (policy_ids.length > 0) return;

	try {
		const policyId = await ensureWalletPolicy();
		await getPrivyClient()
			.wallets()
			.update(id, { policy_ids: [policyId] });
		console.warn("[POLICY_ATTACHED]", { walletId: id, policyId });
	} catch (error) {
		const msg = error instanceof Error ? error.message : String(error);
		console.error("[POLICY_ATTACH_FAILED]", { walletId: id, error: msg });
	}
}

/**
 * Stores a new wallet for the user. `replaces` names the wallet it takes over
 * from, and is the only stored id this overwrites: any other one was stored by
 * another login in the meantime, and is left alone.
 *
 * setCustomMetadata overwrites the whole object, so it is read again right
 * before the write and everything in it is kept, the replaced id included.
 *
 * The user is looked up by email because the SDK only exposes a lookup by id as
 * `users()._get()`, a private method that can change between minor releases.
 */
export async function saveWalletIdToUser(
	email: string,
	walletId: string,
	replaces?: string
): Promise<void> {
	const user = await findUserByEmail(email);
	const metadata = user?.custom_metadata ?? {};

	if (!user || (metadata.server_wallet_id || undefined) !== replaces) {
		throw walletLookupFailed(
			{ email, walletId, replaces, stored: metadata.server_wallet_id },
			user ? "another wallet was stored during this login" : "no user has this email"
		);
	}

	try {
		await getPrivyClient()
			.users()
			.setCustomMetadata(user.id, {
				custom_metadata: {
					...metadata,
					server_wallet_id: walletId,
					// Comma-separated: metadata values are strings, numbers or booleans.
					...(replaces && {
						previous_wallet_ids: [metadata.previous_wallet_ids, replaces]
							.filter(Boolean)
							.join(","),
					}),
				},
			});
	} catch (error) {
		const msg = error instanceof Error ? error.message : String(error);
		console.error("[METADATA_SAVE_FAILED]", {
			userId: user.id,
			walletId,
			error: msg,
		});
		throw new ApiError(500, "Failed to save wallet metadata", "METADATA_SAVE_FAILED");
	}
}

/**
 * Tests if a wallet can be accessed without user authorization.
 * Returns false if the wallet requires owner authorization (user-owned wallet).
 *
 * The caller replaces such a wallet, so a refusal alone is not enough: a bad app
 * secret or an IP allowlist answers 401 or 403 as well. Only a wallet that has
 * an owner can be waiting for the owner's signature.
 * https://docs.privy.io/api-reference/authorization-signatures
 */
export async function testWalletAccess(walletId: string): Promise<boolean> {
	const privy = getPrivyClient();
	try {
		const rpcInput = { message: "access_check" };
		await privy.wallets().ethereum().signMessage(walletId, rpcInput);
		return true;
	} catch (error) {
		const status = privyStatus(error);
		if ((status === 401 || status === 403) && (await readWallet(walletId)).owner_id) {
			return false;
		}
		// Other errors (network, etc.) — assume accessible to avoid unnecessary re-provisioning
		const msg = error instanceof Error ? error.message : String(error);
		console.warn("[WALLET_ACCESS_CHECK_ERROR]", { walletId, error: msg });
		return true;
	}
}

/**
 * A refusal by the wallet's policy is the user's to act on, not a server error.
 * Privy reports it as a 400 with `code: "policy_violation"` in the body; the SDK
 * has no type for that and leaves the body on `error.error`.
 * https://docs.privy.io/basics/troubleshooting/error-handling/api-errors#policy-violation
 */
function throwIfPolicyDenied(error: unknown, walletId: string): void {
	const body = error instanceof PrivyError ? error.error : undefined;
	if ((body as { code?: unknown } | undefined)?.code !== "policy_violation") return;

	console.warn("[POLICY_DENIED]", { walletId });
	throw new ApiError(
		403,
		"The signing policy on this wallet refused this, so nothing was signed. It limits how much native coin (such as ETH) one transaction can send, and on which chains. Send a smaller amount, or ask the operator of this fibx-server to change the policy.",
		"POLICY_DENIED"
	);
}

export async function signTransaction(
	walletId: string,
	transaction: Record<string, unknown>
): Promise<{ signedTransaction: string }> {
	const privy = getPrivyClient();
	try {
		const rpcInput = {
			params: { transaction },
			method: "eth_signTransaction",
		};

		const response = await privy.wallets().ethereum().signTransaction(walletId, rpcInput);
		return { signedTransaction: response.signed_transaction };
	} catch (error) {
		throwIfPolicyDenied(error, walletId);
		const msg = error instanceof Error ? error.message : String(error);
		console.error("[SIGN_TX_FAILED]", { walletId, error: msg });
		throw new ApiError(500, `Transaction signing failed: ${msg}`, "SIGN_TX_FAILED");
	}
}

export async function signMessage(
	walletId: string,
	message: string | Record<string, unknown>
): Promise<{ signature: string }> {
	const privy = getPrivyClient();
	try {
		const msgContent = typeof message === "string" ? message : JSON.stringify(message);
		const rpcInput = { message: msgContent };
		const response = await privy.wallets().ethereum().signMessage(walletId, rpcInput);
		return { signature: response.signature };
	} catch (error) {
		throwIfPolicyDenied(error, walletId);
		const msg = error instanceof Error ? error.message : String(error);
		console.error("[SIGN_MSG_FAILED]", { walletId, error: msg });
		throw new ApiError(500, `Message signing failed: ${msg}`, "SIGN_MSG_FAILED");
	}
}

export async function signTypedData(
	walletId: string,
	{ domain = {}, types, primaryType, message }: TypedData
): Promise<{ signature: string }> {
	const privy = getPrivyClient();
	try {
		const rpcInput = {
			params: {
				typed_data: {
					domain,
					// Our schema leaves the entries opaque; Privy refuses malformed ones.
					types: types as Record<string, { name: string; type: string }[]>,
					primary_type: primaryType,
					message,
				},
			},
		};

		const response = await privy.wallets().ethereum().signTypedData(walletId, rpcInput);
		return { signature: response.signature };
	} catch (error) {
		throwIfPolicyDenied(error, walletId);
		const msg = error instanceof Error ? error.message : String(error);
		console.error("[SIGN_TYPED_DATA_FAILED]", { walletId, error: msg });
		throw new ApiError(500, `Typed data signing failed: ${msg}`, "SIGN_TYPED_DATA_FAILED");
	}
}
