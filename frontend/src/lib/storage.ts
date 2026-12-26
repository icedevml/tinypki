// What the browser remembers for the pages. If it doesn't let websites store anything, even reading `localStorage` throws an
// error; only the remembered settings are lost then.

export function recall(key: string): string | null {
    try {
        return localStorage.getItem(key);
    } catch {
        return null;
    }
}

export function remember(key: string, value: string): void {
    try {
        localStorage.setItem(key, value);
    } catch {
        // not remembered
    }
}
