// Integration code for the common tasks, per language. Kept short and
// dependency-free so a developer can paste it into their backend.

export const LANGUAGES = ["node", "python", "go", "php"] as const;
export const TASKS = [
	"create_verification",
	"webhook_handler",
	"verify_evidence",
	"withdrawal_gate",
] as const;
export type Language = (typeof LANGUAGES)[number];
export type Task = (typeof TASKS)[number];

const node: Record<Task, string> = {
	create_verification: `// Node 20+: create a verification and send the link to your customer.
const res = await fetch(\`\${process.env.ADDRESSPROOFS_URL ?? "https://addressproofs.com"}/api/v1/verifications\`, {
  method: "POST",
  headers: {
    Authorization: \`Bearer \${process.env.ADDRESSPROOFS_API_KEY}\`,
    "Content-Type": "application/json",
  },
  body: JSON.stringify({
    customer_ref: customer.id,            // your own id, A-Z a-z 0-9 . _ : @ / -
    chain: "bitcoin",                     // optional: pre-selects the chain
    expected_address: withdrawal.address, // optional: any other address fails
    redirect_url: "https://app.example.com/withdrawals/done",
  }),
});
if (!res.ok) throw new Error((await res.json()).error?.message);
const verification = await res.json();
// Store verification.id with the withdrawal; send verification.url to the customer.`,

	webhook_handler: `// Express: verify the signature on the RAW body, then act on the event.
import crypto from "node:crypto";
import express from "express";

const app = express();
app.post("/webhooks/addressproofs", express.raw({ type: "application/json" }), (req, res) => {
  const header = req.get("AddressProofs-Signature") ?? "";
  const { t, v1 } = Object.fromEntries(header.split(",").map((p) => p.split("=")));
  const expected = crypto
    .createHmac("sha256", process.env.ADDRESSPROOFS_WEBHOOK_SECRET) // whsec_…
    .update(\`\${t}.\${req.body}\`)
    .digest("hex");
  const ok = v1 && v1.length === expected.length &&
    crypto.timingSafeEqual(Buffer.from(v1), Buffer.from(expected));
  if (!ok || Math.abs(Date.now() / 1000 - Number(t)) > 300) return res.sendStatus(400);

  const event = JSON.parse(req.body.toString("utf8"));
  // event.id is stable across retries: ignore ones you've already handled.
  const v = event.data.verification;
  switch (event.type) {
    case "verification.verified":     /* release the withdrawal to v.address */ break;
    case "verification.needs_review": /* queue for your compliance team */ break;
    case "verification.failed":
    case "verification.expired":      /* keep the withdrawal on hold */ break;
  }
  res.sendStatus(200); // answer 2xx fast; we retry otherwise
});`,

	verify_evidence: `// Check an evidence bundle: unchanged (digest) and issued by AddressProofs (Ed25519).
import crypto from "node:crypto";

const canon = (v) =>
  v === null || typeof v !== "object" ? JSON.stringify(v)
  : Array.isArray(v) ? "[" + v.map(canon).join(",") + "]"
  : "{" + Object.keys(v).sort().filter((k) => v[k] !== undefined)
      .map((k) => JSON.stringify(k) + ":" + canon(v[k])).join(",") + "}";

const { digest, signature, ...body } = bundle;
const data = Buffer.from(canon(body));
const unchanged = crypto.createHash("sha256").update(data).digest("hex") === digest.value;
// Fetch the keys from our address, not from keys_url inside the file.
const { keys } = await (await fetch("https://addressproofs.com/.well-known/jwks.json")).json();
const jwk = keys.find((k) => k.kid === signature.key_id);
const issuedByUs = crypto.verify(null, data,
  crypto.createPublicKey({ key: jwk, format: "jwk" }),
  Buffer.from(signature.value, "base64url"));`,

	withdrawal_gate: `// Gate withdrawals over EUR 1,000 to self-hosted addresses on a verified proof.
async function canRelease(withdrawal) {
  if (withdrawal.amountEur <= 1000 || !withdrawal.selfHosted) return true;
  const url = new URL("/api/v1/verifications", process.env.ADDRESSPROOFS_URL ?? "https://addressproofs.com");
  url.searchParams.set("customer_ref", withdrawal.customerId);
  url.searchParams.set("status", "verified");
  const res = await fetch(url, { headers: { Authorization: \`Bearer \${process.env.ADDRESSPROOFS_API_KEY}\` } });
  const { data } = await res.json();
  // Proven for this exact address? (EVM addresses compare case-insensitively.)
  return data.some((v) => v.address?.toLowerCase() === withdrawal.address.toLowerCase());
}
// If false: create a verification with expected_address = withdrawal.address and hold the withdrawal.`,
};

const python: Record<Task, string> = {
	create_verification: `# Python 3 + requests
import os, requests

r = requests.post(
    f"{os.environ.get('ADDRESSPROOFS_URL', 'https://addressproofs.com')}/api/v1/verifications",
    headers={"Authorization": f"Bearer {os.environ['ADDRESSPROOFS_API_KEY']}"},
    json={
        "customer_ref": customer_id,
        "chain": "bitcoin",                 # optional
        "expected_address": address,        # optional
        "redirect_url": "https://app.example.com/withdrawals/done",
    },
    timeout=20,
)
r.raise_for_status()
verification = r.json()   # send verification["url"] to the customer`,

	webhook_handler: `# Flask: verify on the raw body, then act.
import hmac, hashlib, json, os, time
from flask import Flask, request, abort

app = Flask(__name__)

@app.post("/webhooks/addressproofs")
def addressproofs():
    raw = request.get_data()  # exact bytes
    parts = dict(p.split("=", 1) for p in request.headers.get("AddressProofs-Signature", "").split(","))
    t, v1 = parts.get("t", ""), parts.get("v1", "")
    secret = os.environ["ADDRESSPROOFS_WEBHOOK_SECRET"].encode()  # whsec_…
    expected = hmac.new(secret, f"{t}.".encode() + raw, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, v1) or abs(time.time() - int(t or 0)) > 300:
        abort(400)
    event = json.loads(raw)
    v = event["data"]["verification"]
    if event["type"] == "verification.verified":
        pass  # release the withdrawal to v["address"]
    return "", 200`,

	verify_evidence: `# Check an evidence bundle (pip install cryptography requests)
import base64, hashlib, json, requests
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

def canon(v):
    return json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

body = {k: v for k, v in bundle.items() if k not in ("digest", "signature")}
data = canon(body).encode()
unchanged = hashlib.sha256(data).hexdigest() == bundle["digest"]["value"]
keys = requests.get("https://addressproofs.com/.well-known/jwks.json", timeout=20).json()["keys"]
jwk = next(k for k in keys if k["kid"] == bundle["signature"]["key_id"])
pad = lambda s: s + "=" * (-len(s) % 4)
Ed25519PublicKey.from_public_bytes(base64.urlsafe_b64decode(pad(jwk["x"]))).verify(
    base64.urlsafe_b64decode(pad(bundle["signature"]["value"])), data)  # raises if invalid`,

	withdrawal_gate: `# Gate withdrawals over EUR 1,000 to self-hosted addresses.
def can_release(w):
    if w.amount_eur <= 1000 or not w.self_hosted:
        return True
    r = requests.get(
        "https://addressproofs.com/api/v1/verifications",
        params={"customer_ref": w.customer_id, "status": "verified"},
        headers={"Authorization": f"Bearer {os.environ['ADDRESSPROOFS_API_KEY']}"}, timeout=20)
    return any((v.get("address") or "").lower() == w.address.lower() for v in r.json()["data"])`,
};

const go: Record<Task, string> = {
	create_verification: `// Go: create a verification.
body, _ := json.Marshal(map[string]any{
	"customer_ref":     customerID,
	"chain":            "bitcoin",
	"expected_address": address,
})
req, _ := http.NewRequest("POST", "https://addressproofs.com/api/v1/verifications", bytes.NewReader(body))
req.Header.Set("Authorization", "Bearer "+os.Getenv("ADDRESSPROOFS_API_KEY"))
req.Header.Set("Content-Type", "application/json")
res, err := http.DefaultClient.Do(req)
// decode res.Body: {"id": "...", "url": "...", ...}; send url to the customer`,

	webhook_handler: `// Go: verify the webhook signature on the raw body.
func handler(w http.ResponseWriter, r *http.Request) {
	raw, _ := io.ReadAll(r.Body)
	var t, v1 string
	for _, p := range strings.Split(r.Header.Get("AddressProofs-Signature"), ",") {
		k, v, _ := strings.Cut(p, "=")
		if k == "t" { t = v } else if k == "v1" { v1 = v }
	}
	mac := hmac.New(sha256.New, []byte(os.Getenv("ADDRESSPROOFS_WEBHOOK_SECRET")))
	mac.Write([]byte(t + "."))
	mac.Write(raw)
	ts, _ := strconv.ParseInt(t, 10, 64)
	if !hmac.Equal([]byte(hex.EncodeToString(mac.Sum(nil))), []byte(v1)) || abs(time.Now().Unix()-ts) > 300 {
		http.Error(w, "bad signature", 400)
		return
	}
	// json.Unmarshal(raw, &event); switch event.Type { case "verification.verified": ... }
	w.WriteHeader(200)
}`,

	verify_evidence: `// Go: check the Ed25519 signature of an evidence bundle.
// canonical = JSON of the bundle without "digest" and "signature", keys sorted, no whitespace
// (e.g. decode into map[string]any, delete both keys, then json.Marshal: Go sorts map keys).
pub, _ := base64.RawURLEncoding.DecodeString(jwk.X) // from https://addressproofs.com/.well-known/jwks.json
sig, _ := base64.RawURLEncoding.DecodeString(bundle.Signature.Value)
ok := ed25519.Verify(ed25519.PublicKey(pub), canonical, sig)
// Note: json.Marshal escapes <, > and & by default; use an Encoder with SetEscapeHTML(false).`,

	withdrawal_gate: `// Go: gate on a verified proof for this customer and address.
// GET /api/v1/verifications?customer_ref=<id>&status=verified, then compare each
// item's "address" with the withdrawal address (case-insensitive for 0x addresses).`,
};

const php: Record<Task, string> = {
	create_verification: `<?php // PHP: create a verification.
$ch = curl_init("https://addressproofs.com/api/v1/verifications");
curl_setopt_array($ch, [
  CURLOPT_POST => true,
  CURLOPT_RETURNTRANSFER => true,
  CURLOPT_HTTPHEADER => [
    "Authorization: Bearer " . getenv("ADDRESSPROOFS_API_KEY"),
    "Content-Type: application/json",
  ],
  CURLOPT_POSTFIELDS => json_encode([
    "customer_ref" => $customerId,
    "chain" => "bitcoin",
    "expected_address" => $address,
  ]),
]);
$verification = json_decode(curl_exec($ch), true); // send $verification["url"]`,

	webhook_handler: `<?php // PHP: verify the webhook on the raw body.
$raw = file_get_contents("php://input");
parse_str(str_replace(",", "&", $_SERVER["HTTP_ADDRESSPROOFS_SIGNATURE"] ?? ""), $p);
$expected = hash_hmac("sha256", ($p["t"] ?? "") . "." . $raw, getenv("ADDRESSPROOFS_WEBHOOK_SECRET"));
if (!hash_equals($expected, $p["v1"] ?? "") || abs(time() - (int)($p["t"] ?? 0)) > 300) {
  http_response_code(400); exit;
}
$event = json_decode($raw, true);
if ($event["type"] === "verification.verified") { /* release the withdrawal */ }
http_response_code(200);`,

	verify_evidence: `<?php // PHP 7.2+ (sodium): check an evidence bundle's Ed25519 signature.
// $canonical = JSON of the bundle without digest and signature, keys sorted recursively,
// json_encode(..., JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE).
$b64u = fn($s) => base64_decode(strtr($s, "-_", "+/") . str_repeat("=", (4 - strlen($s) % 4) % 4));
$ok = sodium_crypto_sign_verify_detached($b64u($bundle["signature"]["value"]), $canonical, $b64u($jwk["x"]));`,

	withdrawal_gate: `<?php // PHP: gate on a verified proof.
// GET https://addressproofs.com/api/v1/verifications?customer_ref=$id&status=verified
// and compare each item's "address" with the withdrawal address.`,
};

const ALL: Record<Language, Record<Task, string>> = { node, python, go, php };

export function snippet(language: Language, task: Task): string {
	return ALL[language][task];
}
