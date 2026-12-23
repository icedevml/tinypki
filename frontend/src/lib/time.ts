import dayjs, {type Dayjs} from "dayjs";
import utc from "dayjs/plugin/utc";

dayjs.extend(utc);

/** Parse a timestamp from the API: UTC, usually without a time zone designator. */
export const parseTimestamp = (value: string): Dayjs => dayjs.utc(value);
