import {Tag, Tooltip, Typography} from "antd";

import type {StatusLabel} from "../lib/certificates";

export const Empty = () => <Typography.Text type="secondary">—</Typography.Text>;

export const AdminTag = () => (
    <Tooltip title="Grants access to the TinyPKI panel"><Tag color="gold" style={{margin: 0}}>Admin</Tag></Tooltip>
);

export function Tags({values}: { values: string[] | null }) {
    if (!values?.length) {
        return <Empty/>;
    }

    return (
        <span style={{display: "inline-flex", flexWrap: "wrap", gap: 4}}>
            {values.map((value) => (
                <Tag key={value} style={{margin: 0, whiteSpace: "normal", wordBreak: "break-word"}}>{value}</Tag>
            ))}
        </span>
    );
}

export const StatusTag = ({status}: { status: StatusLabel }) => <Tag color={status.color}>{status.text}</Tag>;
