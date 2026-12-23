import {Tooltip} from "antd";

import {parseTimestamp} from "../lib/time";

/** A timestamp from the API in the user's time zone, with UTC in the tooltip. */
export function TimeText({value, seconds = false}: { value: string; seconds?: boolean }) {
    const time = parseTimestamp(value);

    return (
        <Tooltip title={`${time.format("YYYY-MM-DD HH:mm:ss")} UTC`}>
            <time dateTime={time.toISOString()} style={{whiteSpace: "nowrap", fontVariantNumeric: "tabular-nums"}}>
                {time.local().format(seconds ? "YYYY-MM-DD HH:mm:ss" : "YYYY-MM-DD HH:mm")}
            </time>
        </Tooltip>
    );
}
