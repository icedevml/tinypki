import {LoginOutlined, PlusOutlined} from "@ant-design/icons";
import {Button, Card, Flex, Table, type TableColumnsType, Tag, Tooltip} from "antd";
import {useState} from "react";
import {Link} from "react-router";

import {useStepCA, useStepProvisioners} from "../api/queries";
import type {StepProvisioner} from "../api/types";
import {NotManaged} from "../components/ManagedOnly";
import {Page, QueryError} from "../components/Page";
import {CreateProvisionerDrawer, RegisterProvisionerDrawer} from "../components/ProvisionerForms";
import {ForgetProvisionerButton} from "../components/ForgetProvisioner";
import {SignInPermissionButton} from "../components/SignInPermission";
import {Empty, Tags} from "../components/Tags";
import {formatDuration} from "../lib/duration";
import {provisionerUrl} from "../lib/stepca";

export default function Provisioners() {
    const {data, error, isPending, refetch} = useStepProvisioners();
    const {data: stepCA} = useStepCA();
    const managed = stepCA?.managed ?? false;
    const [drawer, setDrawer] = useState<"create" | "register" | null>(null);

    const columns: TableColumnsType<StepProvisioner> = [
        {
            title: "Name", dataIndex: "name", sorter: (a, b) => a.name.localeCompare(b.name),
            render: (name: string, o) =>
                managed && o.in_step_ca && (o.type === "JWK" || o.type === "ACME")
                    ? <Link to={provisionerUrl(name)}>{name}</Link> : name,
        },
        {title: "Type", dataIndex: "type", render: (type: string) => <Tag>{type}</Tag>},
        {
            title: "In TinyPKI", key: "registered",
            render: (_, o) => (
                <Flex gap={4} wrap>
                    {o.registered ? <Tag color="success">In use</Tag> : <Empty/>}
                    {o.is_default && <Tooltip title="Used to revoke certificates"><Tag color="processing">Default</Tag></Tooltip>}
                    {o.allows_sign_in && (
                        <Tooltip title="Administrators can sign in to this panel with its certificates"><Tag color="warning">Panel sign-in</Tag></Tooltip>
                    )}
                    {!o.in_step_ca && <Tag color="error">Missing in Step CA</Tag>}
                </Flex>
            ),
        },
        {
            title: "Longest certificate", dataIndex: "max_duration",
            render: (value: string | null) => value ? formatDuration(value) : "CA's default",
        },
        ...(managed ? [{
            title: "CA administrators", dataIndex: "step_admins", render: (value: string[]) => <Tags values={value}/>,
        }] : []),
        {
            key: "actions", width: 100,
            // elsewhere it's on the provisioner's own page
            render: (_, o) => o.registered && (!managed || !o.in_step_ca) && (
                <Flex>
                    <SignInPermissionButton provisioner={o} compact/>
                    <ForgetProvisionerButton provisioner={o} compact/>
                </Flex>
            ),
        },
    ];

    return (
        <Page
            title="Provisioners"
            description="Ways in which Step CA issues certificates. TinyPKI itself needs at least one JWK provisioner whose key it holds, to issue and revoke certificates."
            actions={
                <>
                    <Button icon={<LoginOutlined/>} disabled={!data} onClick={() => setDrawer("register")}>
                        Use existing in TinyPKI
                    </Button>
                    {managed && (
                        <Button type="primary" icon={<PlusOutlined/>} onClick={() => setDrawer("create")}>
                            Create provisioner
                        </Button>
                    )}
                </>
            }
        >
            <QueryError error={error} onRetry={() => void refetch()}/>
            {stepCA && !managed && <NotManaged/>}
            <Card styles={{body: {padding: 0}}}>
                <Table size="middle" rowKey={(o) => `${o.type}/${o.name}`} columns={columns} dataSource={data}
                       loading={isPending} scroll={{x: 640}} pagination={false} locale={{emptyText: "No provisioners."}}/>
            </Card>
            <CreateProvisionerDrawer open={drawer === "create"} onClose={() => setDrawer(null)}/>
            <RegisterProvisionerDrawer
                open={drawer === "register"} onClose={() => setDrawer(null)}
                isFirst={!data?.some((o) => o.registered)}
                names={(data ?? []).filter((o) => o.type === "JWK" && !o.registered).map((o) => o.name)}
            />
        </Page>
    );
}
