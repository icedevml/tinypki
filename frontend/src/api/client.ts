/** An error response of the TinyPKI API (or a failure to reach it, with status 0). */
export class ApiError extends Error {
    constructor(readonly status: number, readonly code: string | null, message: string) {
        super(message);
        this.name = "ApiError";
    }
}

interface ValidationIssue {
    loc: (string | number)[];
    msg: string;
}

/** The API reports errors as {error: {code, message}}, {detail: "..."} or FastAPI's list of validation issues. */
export function parseError(status: number, body: unknown): ApiError {
    if (body && typeof body === "object") {
        const {error, detail} = body as {
            error?: string | { code: string; message: string };
            detail?: string | ValidationIssue[];
        };

        if (error && typeof error === "object") {
            return new ApiError(status, error.code, error.message);
        }

        if (typeof detail === "string") {
            return new ApiError(status, null, detail);
        }

        if (Array.isArray(detail)) {
            const issues = detail.map(({loc, msg}) => {
                const field = loc.filter((part) => part !== "body").join(".");
                const text = msg.replace(/^Value error, /, "");
                return field ? `${field}: ${text}` : text;
            });
            return new ApiError(status, "VALIDATION_ERROR", issues.join("; "));
        }
    }

    return new ApiError(status, null, `The server responded with HTTP ${status}.`);
}

export async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
    let response: Response;

    try {
        response = await fetch(path, {
            method,
            headers: body === undefined ? undefined : {"Content-Type": "application/json"},
            body: body === undefined ? undefined : JSON.stringify(body),
        });
    } catch {
        throw new ApiError(0, null, "Unable to reach the server.");
    }

    if (response.status === 204) {
        return undefined as T;
    }

    const isJson = response.headers.get("Content-Type")?.includes("application/json");
    const content: unknown = isJson ? await response.json() : null;

    if (!response.ok || !isJson) {
        throw parseError(response.status, content);
    }

    return content as T;
}
