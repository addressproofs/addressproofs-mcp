// A small client for the AddressProofs REST API (https://addressproofs.com/docs/api).
export class ApiError extends Error {
    status;
    body;
    constructor(status, body) {
        const msg = body?.error?.message ??
            `HTTP ${status}`;
        super(msg);
        this.status = status;
        this.body = body;
    }
}
export class AddressProofsClient {
    cfg;
    constructor(cfg) {
        this.cfg = cfg;
    }
    get hasKey() {
        return !!this.cfg.apiKey;
    }
    async request(method, path, body) {
        if (!this.cfg.apiKey)
            throw new Error("No API key: set ADDRESSPROOFS_API_KEY (an ap_live_… key from Developers → API keys in the dashboard).");
        const res = await (this.cfg.fetch ?? fetch)(`${this.cfg.baseUrl.replace(/\/+$/, "")}${path}`, {
            method,
            headers: {
                Authorization: `Bearer ${this.cfg.apiKey}`,
                Accept: "application/json",
                ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
                "User-Agent": "addressproofs-mcp/0.1.1",
            },
            body: body !== undefined ? JSON.stringify(body) : undefined,
            signal: AbortSignal.timeout(20_000),
        });
        const text = await res.text();
        let parsed = text;
        try {
            parsed = text ? JSON.parse(text) : null;
        }
        catch {
            // keep the text
        }
        if (!res.ok)
            throw new ApiError(res.status, parsed);
        return parsed;
    }
    /** GET a public path (no key needed), e.g. the evidence signing keys. */
    async publicJson(path) {
        const res = await (this.cfg.fetch ?? fetch)(`${this.cfg.baseUrl.replace(/\/+$/, "")}${path}`, {
            headers: { Accept: "application/json" },
            signal: AbortSignal.timeout(20_000),
        });
        if (!res.ok)
            throw new ApiError(res.status, await res.text());
        return (await res.json());
    }
}
