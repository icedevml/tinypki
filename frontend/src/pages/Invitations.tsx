import {DeleteOutlined, PlusOutlined} from "@ant-design/icons";
import {Alert, App, Button, Card, Flex, Input, Table, type TableColumnsType, Tag, Tooltip, Typography} from "antd";
import {useMemo, useState} from "react";
import {Link} from "react-router";

import {useBlueprints, useDeleteInvitation, useInvitations} from "../api/queries";
import type {Invitation} from "../api/types";
import {ConfirmModal} from "../components/ConfirmModal";
import {InvitationDrawer} from "../components/InvitationDrawer";
import {Page, QueryError} from "../components/Page";
import {Empty, StatusTag, Tags} from "../components/Tags";
import {TimeText} from "../components/TimeText";
import {invitationStatus} from "../lib/certificates";

const STATUSES = ["Created", "Opened", "Issued", "Expired", "Locked", "Failed", "Deleted"];

const invitationName = (o: Invitation) => o.subject_common_name ?? o.subject_alt_names[0] ?? `#${o.id}`;

export default function Invitations() {
    const {message} = App.useApp();
    const {data: blueprints} = useBlueprints();
    const {data, error, isPending, refetch, hasNextPage, fetchNextPage, isFetchingNextPage} = useInvitations();
    const deleteInvitation = useDeleteInvitation();
    const [creating, setCreating] = useState(false);
    const [deleting, setDeleting] = useState<Invitation | null>(null);
    const [search, setSearch] = useState("");

    const rows = useMemo(() => {
        const term = search.trim().toLowerCase();
        return data?.pages.flat().filter((o) =>
            [o.subject_common_name ?? "", ...o.subject_alt_names].some((name) => name.toLowerCase().includes(term))
            || !term);
    }, [data, search]);

    const columns: TableColumnsType<Invitation> = [
        {title: "ID", dataIndex: "id", width: 80, sorter: (a, b) => a.id - b.id},
        {
            title: "Common name",
            dataIndex: "subject_common_name",
            width: 180,
            render: (name: string | null, o) => (
                <Flex gap={6} wrap align="center">
                    {name ?? <Empty/>}
                    {o.grants_admin && (
                        <Tooltip title="Grants access to the TinyPKI panel"><Tag color="gold">Admin</Tag></Tooltip>
                    )}
                </Flex>
            ),
        },
        {
            title: "Alternative names", dataIndex: "subject_alt_names", width: 240,
            render: (names: string[]) => <Tags values={names}/>,
        },
        {
            title: "Status",
            key: "status",
            width: 120,
            filters: STATUSES.map((value) => ({text: value, value})),
            onFilter: (value, o) => invitationStatus(o).text === value,
            render: (_, o) => <StatusTag status={invitationStatus(o)}/>,
        },
        {
            title: "Expires", dataIndex: "expires_at", width: 150,
            sorter: (a, b) => a.expires_at.localeCompare(b.expires_at),
            render: (value: string) => <TimeText value={value}/>,
        },
        {title: "Cert. validity", dataIndex: "not_after_days", width: 120, render: (days: number) => `${days} days`},
        {
            title: "Blueprint",
            dataIndex: "blueprint_name",
            width: 140,
            filters: blueprints?.map(({name}) => ({text: name, value: name})),
            onFilter: (value, o) => o.blueprint_name === value,
        },
        {
            title: "Certificate",
            dataIndex: "serial_no",
            width: 160,
            render: (serial: string | null) => serial
                ? <Link className="mono" to={`/certificates/${serial}`} title={serial}>{serial.slice(0, 12)}…</Link>
                : <Empty/>,
        },
        {
            key: "actions",
            width: 60,
            fixed: "right",
            render: (_, o) => (o.status === "CREATED" || o.status === "OPENED") && (
                <Tooltip title="Delete">
                    <Button type="text" danger icon={<DeleteOutlined/>} aria-label={`Delete invitation ${o.id}`}
                            onClick={() => setDeleting(o)}/>
                </Tooltip>
            ),
        },
    ];

    return (
        <Page
            title="Invitations"
            description="An invitation is a one-time code that a person or device exchanges for a certificate, without any access to this panel."
            actions={<>
                <Input.Search allowClear placeholder="Filter by name" aria-label="Filter invitations" value={search}
                              onChange={(e) => setSearch(e.target.value)} style={{width: 240}}/>
                <Button type="primary" icon={<PlusOutlined/>} disabled={!blueprints?.length}
                        onClick={() => setCreating(true)}>
                    New invitation
                </Button>
            </>}
        >
            {blueprints?.length === 0 && (
                <Alert type="warning" showIcon title="Create a blueprint first"
                       description={<>Invitations are based on <Link to="/blueprints">blueprints</Link>.</>}/>
            )}
            <QueryError error={error} onRetry={() => void refetch()}/>
            <Card styles={{body: {padding: 0}}}>
                <Table
                    rowKey="id"
                    size="middle"
                    columns={columns}
                    dataSource={rows}
                    loading={isPending}
                    scroll={{x: 1180}}
                    locale={{emptyText: "No invitations."}}
                    pagination={{defaultPageSize: 25, hideOnSinglePage: true, style: {padding: "0 16px"}}}
                    expandable={rows?.some((o) => o.error_message) ? {
                        rowExpandable: (o) => !!o.error_message,
                        expandedRowRender: (o) => <pre className="mono pem">{o.error_message}</pre>,
                    } : undefined}
                />
            </Card>
            {hasNextPage && (
                <Flex vertical align="center" gap={8}>
                    <Typography.Text type="secondary">
                        Only the latest {data?.pages.flat().length} invitations are loaded; filters apply to them.
                    </Typography.Text>
                    <Button loading={isFetchingNextPage} onClick={() => void fetchNextPage()}>Load older</Button>
                </Flex>
            )}
            <InvitationDrawer open={creating} onClose={() => setCreating(false)}/>
            {deleting && (
                <ConfirmModal
                    open
                    title={`Delete invitation #${deleting.id}?`}
                    okText="Delete"
                    expected={invitationName(deleting)}
                    onClose={() => setDeleting(null)}
                    onConfirm={async () => {
                        await deleteInvitation.mutateAsync(deleting.id);
                        message.success("Invitation deleted");
                    }}
                >
                    <Typography.Paragraph>Its code will stop working.</Typography.Paragraph>
                </ConfirmModal>
            )}
        </Page>
    );
}
