import {Tag, Tooltip, Typography} from "antd";

import type {PanelRole} from "../api/types";
import type {StatusLabel} from "../lib/certificates";

export const Empty = () => <Typography.Text type="secondary">—</Typography.Text>;

export const ROLES: Record<PanelRole, { label: string; description: string }> = {
    ADMIN: {label: "Administrator", description: "Can do everything, including Step CA's configuration"},
    OPERATOR: {
        label: "Operator",
        description: "Only everyday work: invites collaborators with the blueprints you choose and revokes their certificates",
    },
};

/** For blueprints and invitations; nothing if they don't give access to the panel. */
export const RoleTag = ({role}: { role: PanelRole | null }) => role && (
    <Tooltip title="Gives access to the TinyPKI panel">
        <Tag color={role === "ADMIN" ? "gold" : "blue"} style={{margin: 0}}>{ROLES[role].label}</Tag>
    </Tooltip>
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
