# fibx-server

Backend for the [fibx](https://github.com/Fibrous-Finance/fibx) CLI. Proxies all Privy operations (OTP auth, wallet management, transaction signing) so the CLI never touches Privy credentials.

Built with [Hono](https://hono.dev) — works standalone (Docker, VPS) or serverless (Vercel, Cloudflare Workers).

### Wallet Model

Wallets are created as **app-managed** (no owner) — the server controls them
via `PRIVY_APP_ID + PRIVY_APP_SECRET`.

- The service does not expose a raw private-key endpoint: transaction requests
  return signed transaction payloads, while message and typed-data requests
  return signatures
- Every wallet gets a [signing policy](#wallet-policy-privy-signing-layer), older
  ones when their owner next signs in; the server-generated policy evaluates chain
  and native `value` limits for transaction signing
- User-to-wallet mapping is tracked via Privy `custom_metadata.server_wallet_id`
- A stored wallet is never replaced because it could not be read: when Privy
  does not answer, or does not find the wallet, the login fails and nothing is
  created or overwritten (see [Errors](#errors))
- On login, if an existing wallet requires owner authorization (legacy
  user-owned wallet), it is automatically re-provisioned as app-managed. Its id
  is kept in `custom_metadata.previous_wallet_ids` (comma-separated), and the
  rest of the metadata stays as it was

Because the app credentials authorize signing and policy administration, they
and the server that holds them form the administrative trust boundary. The
attached policy adds defense in depth to the normal signing path; it is not a
containment guarantee after full server or app-admin credential compromise.

## API

| Method | Endpoint            | Auth       | Rate Limit                            | Description                              |
| ------ | ------------------- | ---------- | ------------------------------------- | ---------------------------------------- |
| `POST` | `/auth/login`       | —          | [5 req/min per email](#rate-limiting) | Send OTP to email                        |
| `POST` | `/auth/verify`      | —          | [5 req/min per email](#rate-limiting) | Verify OTP, provision wallet, return JWT |
| `POST` | `/wallet/find`      | Bearer JWT | —                                     | Find existing wallet by email            |
| `POST` | `/wallet/create`    | Bearer JWT | 5 req/min                             | Return the caller's wallet               |
| `POST` | `/sign/transaction` | Bearer JWT | —                                     | Return a signed Ethereum transaction     |
| `POST` | `/sign/message`     | Bearer JWT | —                                     | Return a message signature               |
| `POST` | `/sign/typed-data`  | Bearer JWT | —                                     | Return an EIP-712 signature              |
| `GET`  | `/health`           | —          | —                                     | Health check                             |

> `/wallet/create` returns the wallet named by the caller's JWT. Login has
> already provisioned it, so this never makes a second one: a wallet Privy
> cannot find is a `WALLET_MISSING` error here as well.

### Errors

Every error has the same body:

```json
{
	"error": {
		"code": "WALLET_LOOKUP_FAILED",
		"message": "Your wallet could not be read just now. …"
	}
}
```

| Status | Code                   | Meaning                                                                                |
| ------ | ---------------------- | -------------------------------------------------------------------------------------- |
| `400`  | `VALIDATION_ERROR`     | The body is not JSON, or a field is wrong; the message names each one                  |
| `401`  | `UNAUTHORIZED`         | The JWT is missing, invalid or expired                                                 |
| `403`  | `WALLET_MISMATCH`      | The JWT names another wallet                                                           |
| `403`  | `POLICY_DENIED`        | The [wallet policy](#wallet-policy-privy-signing-layer) refused; nothing was signed    |
| `409`  | `WALLET_MISSING`       | Privy does not find the user's wallet; it was not replaced, and retrying does not help |
| `413`  | `VALIDATION_ERROR`     | The body is over 1 MB                                                                  |
| `429`  | `RATE_LIMITED`         | Too many requests; `Retry-After` gives the seconds to wait                             |
| `503`  | `WALLET_LOOKUP_FAILED` | The wallet could not be read; nothing was changed, and a later retry may work          |

Except for a `503`, the message of a `5xx` is "Internal server error" in
production; the cause is in the server's log. `OTP_INIT_FAILED` and
`OTP_VERIFY_FAILED` carry the status Privy answered with.

`WALLET_MISSING` needs the operator. Privy also answers "not found" for an
[archived wallet](https://docs.privy.io/wallets/wallets/archive-a-wallet), which
keeps its keys and its funds: ask Privy support to restore it. Only for a wallet
that is really gone, move the id from `server_wallet_id` to
`previous_wallet_ids` in the user's metadata; the next login then provisions a
new one.

## Setup

```bash
pnpm install
cp .env.example .env   # Fill in values below
pnpm dev
```

## Environment Variables

| Variable                      | Required | Default                   | Description                                    |
| ----------------------------- | -------- | ------------------------- | ---------------------------------------------- |
| `PRIVY_APP_ID`                | Yes      | —                         | Privy application ID                           |
| `PRIVY_APP_SECRET`            | Yes      | —                         | Privy application secret                       |
| `JWT_SECRET`                  | Yes      | —                         | Secret for signing session JWTs (min 32 chars) |
| `PORT`                        | No       | `3001`                    | Server port                                    |
| `NODE_ENV`                    | No       | `development`             | `development`, `production`, or `test`         |
| `PUBLIC_URL`                  | No       | —                         | Public URL for Origin header in production     |
| `ALLOWED_ORIGINS`             | No       | —                         | Comma-separated allowed CORS origins           |
| `TRUST_PROXY_HOPS`            | No       | `1`                       | Reverse proxies in front (see below)           |
| `ALLOWED_CHAIN_IDS`           | No       | `8453,999,143`            | Chain IDs this deployment will sign for        |
| `WALLET_POLICY_ID`            | No       | —                         | Existing Privy policy ID (existence checked)   |
| `WALLET_POLICY_MAX_TX_NATIVE` | No       | `8453:0.5,999:25,143:500` | Native caps for server-generated policy rules  |

**`TRUST_PROXY_HOPS`** controls how the rate limiter identifies a client.
Forwarding headers are client-writable, and each proxy _appends_ the address it
saw, so the limiter counts this many entries in from the right of
`X-Forwarded-For`. Set it to the number of proxies actually in front of the
service — `1` behind App Runner or a single load balancer, `0` when the service
is directly exposed (then no forwarding header is trusted and the socket address
is used). Setting it too high lets a client forge its own bucket key.

**`ALLOWED_CHAIN_IDS`** bounds the signing oracle: `/sign/transaction` and
`/sign/typed-data` reject payloads targeting any other chain, so a stolen token
cannot be used to sign on an unrelated network.

## Wallet Policy (Privy signing layer)

Every agent wallet gets a
[Privy policy](https://docs.privy.io/controls/policies/overview): a new wallet
when it is made, and an older one that has none when its owner next signs in. If
Privy does not take the policy at that moment, the login goes through without it,
`[POLICY_ATTACH_FAILED]` is logged, and the next login tries again.

Privy evaluates the attached policy when it receives a signing request. For the
policy generated by this server:

- Each `eth_signTransaction` allow rule matches one chain and caps the
  transaction's native `value` at `WALLET_POLICY_MAX_TX_NATIVE`.
- An `exportPrivateKey` DENY rule is included in the current generated rule
  set. This describes the attached policy's current behavior, not a permanent
  or immutable guarantee.
- `eth_signTypedData_v4` is allowed when the domain's `chainId` is one of those
  chains. Typed data that names no chain is refused. What the message says is not
  looked at.
- `personal_sign` is allowed without conditions, because the login flow depends
  on it. Its safety depends on this server's authentication.

The first time a wallet needs the policy and `WALLET_POLICY_ID` is not set, the
server creates it and logs its id — pin it via `WALLET_POLICY_ID` afterwards. When
`WALLET_POLICY_ID` is configured, the server fetches it to confirm that it
exists, but it does **not** compare that policy's rules with the rules generated
from `WALLET_POLICY_MAX_TX_NATIVE`; operators must audit the configured policy.
A wallet keeps the policy it has, also when `WALLET_POLICY_ID` changes.

A request the policy refuses is answered with `403` and `POLICY_DENIED`.

The transaction cap applies only to the top-level native `value`. ERC-20
amounts, contract methods, and other calldata are not interpreted by these
policy rules, so those paths rely on this server's authentication, schema, and
application-level validation. The app credentials can administer app-managed
wallets and their policies, which is why this layer is defense in depth rather
than protection from full compromise of that same administrative boundary.

## Deployment

### Standalone (Docker, VPS)

Needs Node.js 20.10 or later. The server starts automatically via `@hono/node-server` when `NODE_ENV` is `development` or `production`:

```bash
pnpm build
node dist/src/index.js
```

### AWS App Runner

| Setting       | Value                                                            |
| ------------- | ---------------------------------------------------------------- |
| Runtime       | Node.js 22                                                       |
| Build command | `npx -y pnpm@10.34.9 install --frozen-lockfile && npm run build` |
| Start command | `npm start`                                                      |
| Port          | `3001`                                                           |

`npm install` does not work as the build command: it ignores the lockfile, and
npm 10 crashes on these packages. App Runner rolls a failed deployment back and
keeps the old version running, so check after each one that `GET /` answers with
the new version.

### Serverless (Vercel, Cloudflare Workers)

The Hono app is exported as the default module:

```typescript
import app from "./src/index.js";
export default app;
```

Use your platform's Hono adapter accordingly.

## Security

### Rate Limiting

- `/auth/login` and `/auth/verify` each allow 5 requests a minute for one email address from one IP, and 30 a minute from one IP over all addresses. People behind the same IP, such as the users of the Telegram bot, do not use up each other's tries
- The first of these limits bounds guessing at a code: 5 tries a minute from one IP, in whatever letter case the email is written
- `/wallet/create` allows 5 requests a minute from one IP
- The IP is found by counting `TRUST_PROXY_HOPS` entries in from the right of `X-Forwarded-For`, so a client cannot forge a fresh bucket by sending its own header
- In-memory rate limiter with ordered-Map cleanup (O(k) where k = expired entries)
- `maxStoreSize` cap (10,000 entries) with LRU eviction to prevent memory exhaustion
- Standard `X-RateLimit-*` and `Retry-After` headers on all rate-limited responses

> The limiter is per instance. Running multiple instances multiplies the
> effective limit; a shared store would be needed for strict global limits.

### Access Control

- All wallet/signing endpoints require a valid JWT (HS256, 7-day expiry)
- Signing endpoints verify wallet ownership — users can only sign with their own wallet (`requireWalletOwnership`)
- `/sign/*` payloads are validated against strict schemas: unknown fields, contract creation, and chains outside `ALLOWED_CHAIN_IDS` are rejected before reaching Privy
- The server-generated
  [wallet policy](#wallet-policy-privy-signing-layer) evaluates chain and
  top-level native `value` conditions for transaction signing; it does not
  inspect ERC-20 or arbitrary contract calldata

### Credential Protection

- `PRIVY_APP_SECRET` is the most critical credential — together with the app
  identity it authorizes app-managed wallet operations and is part of the
  policy-administration trust boundary
- Privy credentials never leave the server, are never sent to the CLI
- `JWT_SECRET` must be at least 32 characters (enforced via Zod schema validation)

### Key Custody

- This service has no endpoint that returns raw private-key material.
- `/sign/transaction` returns the signed transaction payload supplied by
  Privy's signing API; `/sign/message` and `/sign/typed-data` return signatures.
- The CLI receives those signed payloads or signatures, not a raw private key,
  through this service.

## Development

```bash
pnpm install
pnpm dev          # watch mode, loads .env
pnpm test         # vitest unit tests
pnpm typecheck    # tsc --noEmit
pnpm lint         # eslint
pnpm build        # tsc to dist/
```

## Related

- [fibx](https://github.com/Fibrous-Finance/fibx) — the CLI and MCP server this backend serves
- [fibx-telegram-bot](https://github.com/Fibrous-Finance/fibx-telegram-bot) — Telegram interface
- [fibx-skills](https://github.com/Fibrous-Finance/fibx-skills) — Agent Skills

## License

[MIT](https://opensource.org/licenses/MIT)
