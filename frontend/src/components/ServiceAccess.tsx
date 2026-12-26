import {Card, Table, type TableColumnsType, Tag, Typography} from "antd";

import {useCertificateServices} from "../api/queries";
import type {ServiceAccess} from "../api/types";
import {QueryError} from "./Page";
import {Empty} from "./Tags";

function reason(access: ServiceAccess) {
    if (!access.trusted_provisioner) {
        return "The service doesn't accept certificates of this provisioner";
    }

    const reasons = [
        ...access.collaborators.map((name) => `Allowed by name: ${name}`),
        ...access.groups.map((name) => `Member of ${name}`),
    ];
    return reasons.length ? reasons.join("; ") : <Empty/>;
}

const COLUMNS: TableColumnsType<ServiceAccess> = [
    {
        title: "Service", dataIndex: "service",
        render: (name: string, o) => <a href={o.url} target="_blank" rel="noreferrer">{name}</a>,
    },
    {
        title: "Access", key: "access",
        render: (_, o) => !o.allowed ? <Tag>No</Tag> : o.enabled ? <Tag color="success">Yes</Tag> : <Tag color="warning">Service is off</Tag>,
    },
    {title: "Why", key: "why", render: (_, o) => <Typography.Text type="secondary">{reason(o)}</Typography.Text>},
];

/** Which services a certificate gives access to. Nothing if there are no services. */
export function ServiceAccessCard({serialNo, valid}: { serialNo: string; valid: boolean }) {
    const {data, error, refetch} = useCertificateServices(serialNo);

    if (error) {
        return <Card title="Services"><QueryError error={error} onRetry={() => void refetch()}/></Card>;
    }

    if (!data?.length) {
        return null;
    }

    return (
        <Card title="Services" styles={valid ? {body: {padding: 0}} : undefined}>
            {valid
                ? <Table size="middle" rowKey="service" columns={COLUMNS} dataSource={data} pagination={false} scroll={{x: 560}}/>
                : "The certificate isn't valid, so it gives access to no services."}
        </Card>
    );
}
