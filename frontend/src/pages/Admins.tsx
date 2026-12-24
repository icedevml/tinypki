import {DeleteOutlined, PlusOutlined} from "@ant-design/icons";
import {App, Button, Card, Flex, Table, type TableColumnsType, Tag, Tooltip, Typography} from "antd";
import {useState} from "react";
import {Link} from "react-router";

import {useAdmins, useBlueprints, useMe, useRemoveAdmin} from "../api/queries";
import type {Admin} from "../api/types";
import {ConfirmModal} from "../components/ConfirmModal";
import {InvitationDrawer} from "../components/InvitationDrawer";
import {Page, QueryError} from "../components/Page";
import {TimeText} from "../components/TimeText";

export default function Admins() {
    const {message} = App.useApp();
    const {data: me} = useMe();
    const {data: blueprints} = useBlueprints();
    const {data, error, isPending, refetch} = useAdmins();
    const removeAdmin = useRemoveAdmin();
    const [inviting, setInviting] = useState(false);
    const [removing, setRemoving] = useState<Admin | null>(null);
    const canInvite = !!blueprints?.some((o) => o.grants_admin);
    // the last one who can still sign in: identities without a valid certificate don't count
    const isLast = (admin: Admin) => data?.length === 1 || (admin.valid_certificates.length > 0
        && !data?.some((other) => other.identity !== admin.identity && other.valid_certificates.length > 0));

    const columns: TableColumnsType<Admin> = [
        {
            title: "Identity", dataIndex: "identity", sorter: (a, b) => a.identity.localeCompare(b.identity),
            render: (identity: string) => <Flex gap={8}>{identity}{identity === me?.identity && <Tag>You</Tag>}</Flex>,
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
            title="Administrators"
            description="Administrators sign in to this panel and the API with a client certificate issued through TinyPKI. Its common name, DNS name or e-mail address must equal the administrator's identity. New ones are invited with a blueprint for administrators."
            actions={
                <Tooltip title={blueprints && !canInvite && "Create a blueprint for administrators first"}>
                    <Button type="primary" icon={<PlusOutlined/>} disabled={!canInvite} onClick={() => setInviting(true)}>
                        Invite administrator
                    </Button>
                </Tooltip>
            }
        >
            <QueryError error={error} onRetry={() => void refetch()}/>
            <Card styles={{body: {padding: 0}}}>
                <Table size="middle" rowKey="identity" columns={columns} dataSource={data} loading={isPending} scroll={{x: 720}}
                       pagination={false}/>
            </Card>
            <InvitationDrawer open={inviting} admin onClose={() => setInviting(false)}/>
            {removing && (
                <ConfirmModal
                    open
                    title={`Remove administrator ${removing.identity}?`}
                    okText="Remove"
                    expected={removing.identity}
                    onClose={() => setRemoving(null)}
                    onConfirm={async () => {
                        await removeAdmin.mutateAsync(removing.identity);
                        message.success("Administrator removed");
                    }}
                >
                    <Typography.Paragraph>
                        Their valid certificates are revoked, so they stop working everywhere, not only in this
                        panel. Administrator invitations with this name that haven't been redeemed are deleted.
                    </Typography.Paragraph>
                </ConfirmModal>
            )}
        </Page>
    );
}
