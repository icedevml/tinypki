import {Card, Input, Table, type TableColumnsType, Typography} from "antd";
import {Link, useSearchParams} from "react-router";

import {useCertificates} from "../api/queries";
import type {Certificate} from "../api/types";
import {Page, QueryError} from "../components/Page";
import {Empty, StatusTag, Tags} from "../components/Tags";
import {TimeText} from "../components/TimeText";
import {certificateStatus, certificateTitle} from "../lib/certificates";

const COLUMNS: TableColumnsType<Certificate> = [
    {
        title: "Subject",
        key: "subject",
        width: 180,
        render: (_, cert) => (
            <Link to={`/certificates/${cert.serial_no}`} title={cert.subject_name ?? undefined}
                  style={{wordBreak: "break-word"}}>
                {certificateTitle(cert)}
            </Link>
        ),
    },
    {
        title: "Alternative names",
        dataIndex: "subject_alt_names",
        width: 220,
        render: (names: string[] | null) => <Tags values={names}/>,
    },
    {title: "Status", key: "status", width: 110, render: (_, cert) => <StatusTag status={certificateStatus(cert)}/>},
    {title: "Valid from", dataIndex: "time_not_before", width: 150, render: (v: string) => <TimeText value={v}/>},
    {title: "Valid until", dataIndex: "time_not_after", width: 150, render: (v: string) => <TimeText value={v}/>},
    {
        title: "Extended key usage",
        dataIndex: "ext_key_usage",
        width: 180,
        render: (usage: string[] | null) => <Tags values={usage}/>,
    },
    {title: "Provisioner", dataIndex: "provisioner_name", width: 130, render: (v: string | null) => v ?? <Empty/>},
    {
        title: "Serial number",
        dataIndex: "serial_no",
        width: 190,
        render: (serial: string) => (
            <Typography.Text className="mono" copyable={{text: serial}} title={serial}>
                {serial.length > 14 ? `${serial.slice(0, 14)}…` : serial}
            </Typography.Text>
        ),
    },
];

export default function Certificates() {
    const [params, setParams] = useSearchParams();
    const search = params.get("search") ?? "";
    const page = Math.max(1, Number.parseInt(params.get("page") ?? "", 10) || 1);
    const {data, error, isPending, isPlaceholderData, refetch} =
        useCertificates({search, page, cursor: params.get("cursor")});

    const goTo = (nextPage: number) => {
        const next = new URLSearchParams(search ? {search} : {});

        if (nextPage > 1) {
            next.set("page", String(nextPage));

            // certificates issued in the meantime must not shift the pages
            if (data?.pages.cursor) {
                next.set("cursor", data.pages.cursor);
            }
        }

        setParams(next);
    };

    return (
        <Page
            title="Certificates"
            description="Every X.509 certificate issued by your Step CA, newest first."
            actions={
                <Input.Search
                    key={search}
                    defaultValue={search}
                    allowClear
                    enterButton
                    placeholder="Name, serial number or fingerprint"
                    aria-label="Search certificates"
                    style={{width: 340, maxWidth: "100%"}}
                    onSearch={(value) => setParams(value.trim() ? {search: value.trim()} : {})}
                />
            }
        >
            <QueryError error={error} onRetry={() => void refetch()}/>
            <Card styles={{body: {padding: 0}}}>
                <Table
                    rowKey="serial_no"
                    size="middle"
                    columns={COLUMNS}
                    dataSource={data?.result.data}
                    loading={isPending || isPlaceholderData}
                    scroll={{x: 1250}}
                    locale={{emptyText: search ? "No certificates match your search." : "No certificates yet."}}
                    pagination={{
                        current: page,
                        pageSize: data?.pages.page_size ?? 100,
                        total: data?.result.count ?? 0,
                        showSizeChanger: false,
                        showTotal: (total, [from, to]) => `${from}–${to} of ${total}`,
                        style: {padding: "0 16px"},
                        onChange: goTo,
                    }}
                />
            </Card>
        </Page>
    );
}
