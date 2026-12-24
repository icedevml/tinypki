import {InputNumber, Select, Space} from "antd";
import {useState} from "react";

import {DURATION_UNITS, type DurationUnit, splitDuration} from "../lib/duration";

interface Draft {
    value: string | null;
    amount: number | null;
    unit: DurationUnit;
}

/** A number and its unit; the value is a duration such as "90d", or null when there's no number. */
export function DurationInput({id, value, onChange, placeholder, defaultUnit = "d"}: {
    id?: string;
    value?: string | null;
    onChange?: (value: string | null) => void;
    placeholder?: string;
    defaultUnit?: DurationUnit;
}) {
    const read = (text: string | null, unit: DurationUnit): Draft =>
        ({value: text, amount: null, unit, ...(text ? splitDuration(text) : null)});

    const [draft, setDraft] = useState(() => read(value || null, defaultUnit));
    // what is being typed stays as it is (60 minutes don't turn into 1 hour), unless the form sets another value
    const {amount, unit} = draft.value === (value || null) ? draft : read(value || null, draft.unit);

    const change = (newAmount: number | null, newUnit: DurationUnit) => {
        const next = newAmount ? `${newAmount}${newUnit}` : null;
        setDraft({value: next, amount: newAmount, unit: newUnit});
        onChange?.(next);
    };

    return (
        <Space.Compact block style={{maxWidth: 260}}>
            <InputNumber id={id} min={1} precision={0} value={amount} placeholder={placeholder} style={{width: "100%"}}
                         onChange={(n) => change(n, unit)}/>
            <Select aria-label="Unit" value={unit} style={{width: 108}} popupMatchSelectWidth={false}
                    onChange={(u) => change(amount, u)}
                    // seconds only if they are used already, e.g. in a provisioner created with Step CLI
                    options={DURATION_UNITS.filter((u) => u.value !== "s" || unit === "s")
                        .map(({value: key, label}) => ({value: key, label}))}/>
        </Space.Compact>
    );
}
