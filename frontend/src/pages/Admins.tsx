import {DeleteOutlined, PlusOutlined} from "@ant-design/icons";
import {App, Button, Card, Flex, Select, Table, type TableColumnsType, Tag, Tooltip, Typography} from "antd";
import {useState} from "react";
import {Link} from "react-router";

import {useAdmins, useBlueprints, useMe, useRemoveAdmin, useSetRole} from "../api/queries";
import type {Admin, PanelRole} from "../api/types";
import {ConfirmModal} from "../components/ConfirmModal";
import {InvitationDrawer} from "../components/InvitationDrawer";
import {Page, QueryError} from "../components/Page";
import {ROLES} from "../components/Tags";
import {TimeText} from "../components/TimeText";
import {TurnedOffAlerts, useTurnedOff} from "../components/TurnedOff";

export default function Admins() {
    const {message, modal} = App.useApp();
    const {data: me} = useMe();
    const {data: blueprints} = useBlueprints();
    const {data, error, isPending, refetch} = useAdmins();
    const removeAdmin = useRemoveAdmin();
    const setRole = useSetRole();
    const [inviting, setInviting] = useState(false);
    const [removing, setRemoving] = useState<Admin | null>(null);
    const turnedOff = useTurnedOff().includes("INVITATIONS");
    const canInvite = !turnedOff && !!blueprints?.some((o) => o.grants_role);
    // the last one who can still sign in: identities without a valid certificate don't count
    const isLast = (admin: Admin) => {
        const others = data?.filter((o) => o.role === "ADMIN" && o.identity !== admin.identity) ?? [];
        return admin.role === "ADMIN" && (!others.length
            || (admin.valid_certificates.length > 0 && !others.some((o) => o.valid_certificates.length > 0)));
    };

    const changeRole = (admin: Admin, role: PanelRole) => modal.confirm({
        title: `Make ${admin.identity} an ${ROLES[role].label.toLowerCase()}?`,
        content: `${ROLES[role].description}. This applies at once, also to certificates issued before.`,
        okText: "Change role",
        onOk: async () => {
            try {
                await setRole.mutateAsync({identity: admin.identity, role});
                message.success("Role changed");
            } catch (e) {
                message.error((e as Error).message);
            }
        },
    });

    const columns: TableColumnsType<Admin> = [
        {
            title: "Identity", dataIndex: "identity", sorter: (a, b) => a.identity.localeCompare(b.identity),
            render: (identity: string) => <Flex gap={8}>{identity}{identity === me?.identity && <Tag>You</Tag>}</Flex>,
        },
        {
            title: "Role", dataIndex: "role", width: 170,
            render: (role: PanelRole, o) => (
                <Tooltip title={isLast(o) ? "The last administrator with a valid certificate" : ROLES[role].description}>
                    <Select value={role} disabled={isLast(o)} style={{width: 150}} aria-label={`Role of ${o.identity}`}
                            onChange={(value) => changeRole(o, value)}
                            options={Object.entries(ROLES).map(([value, {label}]) => ({value, label}))}/>
                </Tooltip>
            ),
        },
        {title: "Added", dataIndex: "created_at", render: (value: string) => <TimeText value={value}/>},
        {title: "Added by", dataIndex: "created_by", render: (value: string | null) => value ?? "Bootstrap"},
        {
            title: "Valid certificates", dataIndex: "valid_certificates",
            render: (serials: string[]) => serials.length
                ? <Flex gap={12} wrap>{serials.map((serial) => (
                    <Link key={serial} className="mono" to={`/certificates/${serial}`} title={serial}>
                        {serial.slice(0, 12)}…
                    </Link>
                ))}</Flex>
                : <Typography.Text type="secondary">None</Typography.Text>,
        },
        {
            key: "actions", width: 60,
            render: (_, o) => (
                <Tooltip title={isLast(o) ? "The last administrator with a valid certificate can't be removed" : "Remove"}>
                    <Button type="text" danger icon={<DeleteOutlined/>} aria-label={`Remove ${o.identity}`}
                            disabled={isLast(o)} onClick={() => setRemoving(o)}/>
                </Tooltip>
            ),
        },
    ];

    return (
        <Page
            title="Panel users"
            description="They sign in to this panel and the API with a client certificate issued through TinyPKI. A DNS name or an e-mail address among its alternative names must equal the identity. New ones are invited with a blueprint that gives access to the panel."
            actions={
                <Tooltip title={blueprints && !canInvite && !turnedOff && "Create a blueprint that gives access to the panel first"}>
                    <Button type="primary" icon={<PlusOutlined/>} disabled={!canInvite} onClick={() => setInviting(true)}>
                        Invite user
                    </Button>
                </Tooltip>
            }
        >
            <TurnedOffAlerts features={["INVITATIONS"]}
                             consequences="New panel users can't be invited, and the present ones can't get new certificates before theirs expire."/>
            <QueryError error={error} onRetry={() => void refetch()}/>
            <Card styles={{body: {padding: 0}}}>
                <Table size="middle" rowKey="identity" columns={columns} dataSource={data} loading={isPending} scroll={{x: 860}}
                       pagination={false}/>
            </Card>
            <InvitationDrawer open={inviting} panel onClose={() => setInviting(false)}/>
            {removing && (
                <ConfirmModal
                    open
                    title={`Remove ${removing.identity} from the panel?`}
                    okText="Remove"
                    expected={removing.identity}
                    onClose={() => setRemoving(null)}
                    onConfirm={async () => {
                        await removeAdmin.mutateAsync(removing.identity);
                        message.success("User removed");
                    }}
                >
                    <Typography.Paragraph>
                        Their valid certificates are revoked, so they stop working everywhere, not only in this
                        panel. Invitations to the panel with this name that haven't been redeemed are deleted.
                    </Typography.Paragraph>
                </ConfirmModal>
            )}
        </Page>
    );
}
