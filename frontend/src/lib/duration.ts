/** Durations as the API writes them: Go's notation (1h30m, 2160h0m0s), with days (d) and years (y, 365 days) added. */
export type DurationUnit = "s" | "m" | "h" | "d" | "y";

export const DURATION_UNITS: { value: DurationUnit; label: string; seconds: number }[] = [
    {value: "s", label: "seconds", seconds: 1},
    {value: "m", label: "minutes", seconds: 60},
    {value: "h", label: "hours", seconds: 3600},
    {value: "d", label: "days", seconds: 24 * 3600},
    {value: "y", label: "years", seconds: 365 * 24 * 3600},
];

const SECONDS: Record<string, number> = {
    ...Object.fromEntries(DURATION_UNITS.map(({value, seconds}) => [value, seconds])),
    ms: 1e-3, us: 1e-6, "µs": 1e-6, ns: 1e-9,
};

const PART = "(\\d+\\.?\\d*|\\.\\d+)(ns|µs|us|ms|[ydhms])";

/** In seconds; null if it isn't a duration. */
export function parseDuration(value: string): number | null {
    return new RegExp(`^(${PART})+$`).test(value)
        ? [...value.matchAll(new RegExp(PART, "g"))].reduce((sum, [, n, unit]) => sum + Number(n) * SECONDS[unit], 0)
        : null;
}

export interface SplitDuration {
    amount: number;
    unit: DurationUnit;
}

/** As one number in the largest unit that fits: 2160h -> 90 days. A choice between days and years is kept: 365d. */
export function splitDuration(value: string): SplitDuration | null {
    const chosen = /^(\d+)([dy])$/.exec(value);

    if (chosen) {
        return {amount: Number(chosen[1]), unit: chosen[2] as DurationUnit};
    }

    const seconds = parseDuration(value);

    if (seconds === null) {
        return null;
    }

    const unit = [...DURATION_UNITS].reverse().find((u) =>
        // a single day is better known as 24 hours
        seconds % u.seconds === 0 && seconds >= (u.value === "d" ? 2 : 1) * u.seconds) ?? DURATION_UNITS[0];

    return {amount: seconds / unit.seconds, unit: unit.value};
}

/** Written out: "90 days", "1 year". */
export function formatDuration(value: string): string {
    const split = splitDuration(value);

    if (!split) {
        return value;
    }

    const {label} = DURATION_UNITS.find((u) => u.value === split.unit)!;
    return `${split.amount} ${split.amount === 1 ? label.slice(0, -1) : label}`;
}
