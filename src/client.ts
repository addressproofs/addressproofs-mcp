// A small client for the AddressProofs REST API (https://addressproofs.com/docs/api).

export interface ClientConfig {
	/** ap_live_… key from the dashboard (Developers → API keys). */
	apiKey?: string;
	/** Default https://addressproofs.com. */
	baseUrl: string;
	fetch?: typeof fetch;
}

export class ApiError extends Error {
	constructor(
		readonly status: number,
		readonly body: unknown,
	) {
		const msg =
			(body as { error?: { message?: string } } | null)?.error?.message ??
			`HTTP ${status}`;
		super(msg);
	}
}

export class AddressProofsClient {
	constructor(private readonly cfg: ClientConfig) {}

	get hasKey(): boolean {
		return !!this.cfg.apiKey;
	}

	async request<T = unknown>(
		method: "GET" | "POST",
		path: string,
		body?: unknown,
	): Promise<T> {
		if (!this.cfg.apiKey)
			throw new Error(
				"No API key: set ADDRESSPROOFS_API_KEY (an ap_live_… key from Developers → API keys in the dashboard).",
			);
		const res = await (this.cfg.fetch ?? fetch)(
			`${this.cfg.baseUrl.replace(/\/+$/, "")}${path}`,
			{
				method,
				headers: {
					Authorization: `Bearer ${this.cfg.apiKey}`,
					Accept: "application/json",
					...(body !== undefined ? { "Content-Type": "application/json" } : {}),
					"User-Agent": "addressproofs-mcp/0.1.1",
				},
				body: body !== undefined ? JSON.stringify(body) : undefined,
				signal: AbortSignal.timeout(20_000),
			},
		);
		const text = await res.text();
		let parsed: unknown = text;
		try {
			parsed = text ? JSON.parse(text) : null;
		} catch {
			// keep the text
		}
		if (!res.ok) throw new ApiError(res.status, parsed);
		return parsed as T;
	}

	/** GET a public path (no key needed), e.g. the evidence signing keys. */
	async publicJson<T = unknown>(path: string): Promise<T> {
		const res = await (this.cfg.fetch ?? fetch)(
			`${this.cfg.baseUrl.replace(/\/+$/, "")}${path}`,
			{
				headers: { Accept: "application/json" },
				signal: AbortSignal.timeout(20_000),
			},
		);
		if (!res.ok) throw new ApiError(res.status, await res.text());
		return (await res.json()) as T;
	}
}
