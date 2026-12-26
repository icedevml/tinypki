import {StopOutlined, UnlockOutlined} from "@ant-design/icons";
import {App, Button, Card, Flex, Input, Table, type TableColumnsType, Tag, Tooltip, Typography} from "antd";
import {useState} from "react";
import {Link} from "react-router";

import {ACCOUNTS_PER_PAGE, useAccounts, useSetAccountBlocked} from "../api/queries";
import type {Account} from "../api/types";
import {ConfirmModal} from "../components/ConfirmModal";
import {Page, QueryError} from "../components/Page";
import {Empty} from "../components/Tags";
import {TimeText} from "../components/TimeText";

/** As in the webapp's internal/enrollment.py. */
const WRONG_CODES_LIMIT = 5;

const accountName = (o: Account) => o.username ?? o.email ?? o.subject;

export default function Accounts() {
    const {message} = App.useApp();
    const [search, setSearch] = useState("");
    const [page, setPage] = useState(1);
    const {data, error, isPending, refetch} = useAccounts({search, page});
    const setBlocked = useSetAccountBlocked();
    const [blocking, setBlocking] = useState<Account | null>(null);

    const unblock = async (account: Account) => {
        try {
            await setBlocked.mutateAsync({id: account.id, blocked: false});
            message.success("Account unblocked");
        } catch (e) {
            message.error((e as Error).message);
        }
    };

    const columns: TableColumnsType<Account> = [
        {
            title: "Account", key: "account",
            render: (_, o) => (
                <Flex vertical>
                    <Flex gap={8} align="center">
                        {accountName(o)}{o.blocked && <Tag color="error" style={{margin: 0}}>
                            {o.wrong_codes >= WRONG_CODES_LIMIT ? "Blocked: too many wrong codes" : "Blocked"}
                        </Tag>}
                    </Flex>
                    {o.name && <Typography.Text type="secondary">{o.name}</Typography.Text>}
                </Flex>
            ),
        },
        {title: "E-mail", dataIndex: "email", render: (value: string | null) => value ?? <Empty/>},
        {title: "Provider", dataIndex: "provider_name"},
        {title: "Last signed in", dataIndex: "last_sign_in_at", render: (value: string) => <TimeText value={value}/>},
        {
            title: "Valid certificates", dataIndex: "valid_certificates",
            render: (serials: string[]) => serials.length
                ? <Flex gap={12} wrap>{serials.map((serial) => (
                    <Link key={serial} className="mono" to={`/certificates/${serial}`} title={serial}>
                        {serial.slice(0, 12)}…
                    </Link>
                ))}</Flex>
                : <Empty/>,
        },
        {
            key: "actions", width: 100, fixed: "right",
            // an account that was blocked because of wrong codes still has its certificates
            render: (_, o) => <Flex justify="end">
                {o.blocked && <Tooltip title="Unblock">
                    <Button type="text" icon={<UnlockOutlined/>} aria-label={`Unblock ${accountName(o)}`}
                            onClick={() => void unblock(o)}/>
                </Tooltip>}
                {(!o.blocked || o.valid_certificates.length > 0) && <Tooltip title="Block and revoke certificates">
                    <Button type="text" danger icon={<StopOutlined/>} aria-label={`Block ${accountName(o)}`}
                            onClick={() => setBlocking(o)}/>
                </Tooltip>}
            </Flex>,
        },
    ];

    return (
        <Page
            title="Accounts"
            description="Collaborators who got a certificate, or entered a one-time code, after signing in with an identity provider. Deleting their account there doesn't affect certificates they already have: block them here."
            actions={<Input.Search allowClear placeholder="Search by name or e-mail" aria-label="Search accounts"
                                   onSearch={(value) => {
                                       setSearch(value);
                                       setPage(1);
                                   }} style={{width: 280}}/>}
        >
            <QueryError error={error} onRetry={() => void refetch()}/>
            <Card styles={{body: {padding: 0}}}>
                <Table size="middle" rowKey="id" columns={columns} dataSource={data?.accounts} loading={isPending}
                       scroll={{x: 900}} locale={{emptyText: "No accounts."}}
                       pagination={{current: page, total: data?.count, pageSize: ACCOUNTS_PER_PAGE, onChange: setPage,
                           showSizeChanger: false, hideOnSinglePage: true, style: {padding: "0 16px"}}}/>
            </Card>
            {blocking && (
                <ConfirmModal
                    open
                    title={`Block ${accountName(blocking)}?`}
                    okText="Block"
                    expected={accountName(blocking)}
                    onClose={() => setBlocking(null)}
                    onConfirm={async () => {
                        await setBlocked.mutateAsync({id: blocking.id, blocked: true});
                        message.success("Account blocked");
                    }}
                >
                    <Typography.Paragraph>
                        {blocking.valid_certificates.length
                            ? `All of their valid certificates (${blocking.valid_certificates.length}) are revoked, which can't be undone, and they can't get new ones.`
                            : "They can't get new certificates any more."}
                    </Typography.Paragraph>
                </ConfirmModal>
            )}
        </Page>
    );
}
