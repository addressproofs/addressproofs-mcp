// Local checks a developer needs while integrating: webhook signatures and
// evidence bundles. Same rules as the docs (/docs/webhooks, /docs/evidence).
import {
	createHash,
	createHmac,
	createPublicKey,
	timingSafeEqual,
	verify,
} from "node:crypto";

/** JSON with sorted keys and no whitespace (undefined values dropped). */
export function canonicalJson(value: unknown): string {
	if (value === null || typeof value !== "object")
		return JSON.stringify(value) ?? "null";
	if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
	const o = value as Record<string, unknown>;
	return `{${Object.keys(o)
		.sort()
		.filter((k) => o[k] !== undefined)
		.map((k) => `${JSON.stringify(k)}:${canonicalJson(o[k])}`)
		.join(",")}}`;
}

export interface WebhookCheck {
	valid: boolean;
	reasons: string[];
	timestamp?: number;
	ageSeconds?: number;
	expected?: string;
}

/**
 * Check an `AddressProofs-Signature: t=<unix>,v1=<hex>` header against the raw
 * body and the endpoint's whsec_ secret: HMAC-SHA256(secret, "<t>.<body>").
 */
export function checkWebhookSignature(
	header: string,
	rawBody: string,
	secret: string,
	now = Math.floor(Date.now() / 1000),
	toleranceSeconds = 300,
): WebhookCheck {
	const reasons: string[] = [];
	const value = header
		.replace(/^\s*AddressProofs-Signature\s*:\s*/i, "")
		.trim();
	const parts = Object.fromEntries(
		value.split(",").map((p) => {
			const i = p.indexOf("=");
			return [p.slice(0, i).trim(), p.slice(i + 1).trim()];
		}),
	);
	const t = Number(parts.t);
	const v1 = String(parts.v1 ?? "").toLowerCase();
	if (!Number.isInteger(t)) reasons.push("The header has no t=<unix seconds>.");
	if (!/^[0-9a-f]{64}$/.test(v1))
		reasons.push("The header has no v1=<64 hex characters>.");
	if (!secret.startsWith("whsec_"))
		reasons.push(
			"The secret should start with whsec_ (Developers → Webhooks in the dashboard).",
		);
	if (reasons.length) return { valid: false, reasons };
	const expected = createHmac("sha256", secret)
		.update(`${t}.${rawBody}`)
		.digest("hex");
	const match = timingSafeEqual(Buffer.from(expected), Buffer.from(v1));
	const age = now - t;
	if (!match)
		reasons.push(
			"The signature doesn't match. Use the exact raw body bytes (before any JSON parsing or re-serialising) and the current secret (it changes when rotated).",
		);
	if (Math.abs(age) > toleranceSeconds)
		reasons.push(
			`The timestamp is ${age} seconds from now; reject anything more than ${toleranceSeconds} seconds off (replays).`,
		);
	return {
		valid: match && Math.abs(age) <= toleranceSeconds,
		reasons,
		timestamp: t,
		ageSeconds: age,
		expected,
	};
}

export interface Jwk {
	kty: string;
	crv: string;
	x: string;
	kid: string;
	retired?: boolean;
}

export interface EvidenceCheck {
	digestOk: boolean;
	signatureOk: boolean | null;
	keyId?: string;
	keyRetired?: boolean;
	reasons: string[];
}

/** Check an evidence bundle's digest and our Ed25519 signature with the published keys. */
export function checkEvidenceBundle(
	bundle: Record<string, unknown>,
	keys: Jwk[],
): EvidenceCheck {
	const reasons: string[] = [];
	const { digest, signature, ...body } = bundle as {
		digest?: { value?: string };
		signature?: { key_id?: string; value?: string };
	} & Record<string, unknown>;
	const canonical = canonicalJson(body);
	const digestOk =
		!!digest?.value &&
		createHash("sha256").update(canonical).digest("hex") === digest.value;
	if (!digestOk)
		reasons.push(
			"The digest doesn't match: the file was changed after it was made, or it isn't an evidence bundle.",
		);
	if (!signature?.value || !signature.key_id) {
		reasons.push("No signature: bundles made before version 2 aren't signed.");
		return { digestOk, signatureOk: null, reasons };
	}
	const jwk = keys.find((k) => k.kid === signature.key_id);
	if (!jwk) {
		reasons.push(
			`Key ${signature.key_id} isn't published at /.well-known/jwks.json.`,
		);
		return { digestOk, signatureOk: false, keyId: signature.key_id, reasons };
	}
	let signatureOk = false;
	try {
		signatureOk = verify(
			null,
			Buffer.from(canonical),
			createPublicKey({
				key: { kty: jwk.kty, crv: jwk.crv, x: jwk.x },
				format: "jwk",
			}),
			Buffer.from(signature.value, "base64url"),
		);
	} catch {
		signatureOk = false;
	}
	if (!signatureOk)
		reasons.push(
			"The signature doesn't verify with our published key: the bundle was changed or didn't come from us.",
		);
	return {
		digestOk,
		signatureOk,
		keyId: jwk.kid,
		keyRetired: !!jwk.retired,
		reasons,
	};
}
