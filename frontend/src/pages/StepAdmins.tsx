import {DeleteOutlined, PlusOutlined, SwapOutlined} from "@ant-design/icons";
import {
    Alert, App, Button, Card, Drawer, Flex, Form, Input, Radio, Select, Table, type TableColumnsType, Tag, Tooltip, Typography,
} from "antd";
import {useState} from "react";

import {type StepAdminChange, useChangeStepAdmin, useStepAdmins, useStepProvisioners} from "../api/queries";
import type {StepAdmin, StepAdminType, SuperAdminLogin} from "../api/types";
import {ManagedOnly} from "../components/ManagedOnly";
import {Page, QueryError} from "../components/Page";

const TYPES: Record<StepAdminType, string> = {ADMIN: "Administrator", SUPER_ADMIN: "Super administrator"};

interface Values {
    subject: string;
    provisioner: string;
    type: StepAdminType;
    login: SuperAdminLogin;
}

type Action = { action: "add" } | Exclude<StepAdminChange, { action: "add" }>;

const TITLES = {add: "Add CA administrator", type: "Change administrator's type", remove: "Remove CA administrator"};
const DONE = {add: "Administrator added", type: "Administrator changed", remove: "Administrator removed"};

function ChangeForm({action, admins, onSaved}: { action: Action; admins: StepAdmin[]; onSaved: () => void }) {
    const {message} = App.useApp();
    const change = useChangeStepAdmin();
    const {data: provisioners} = useStepProvisioners();
    const isAdd = action.action === "add";
    // the usual one, or whoever else may do it; one can't change the own type
    const supers = admins.filter((a) => a.type === "SUPER_ADMIN" && a.provisioner
        && !(action.action === "type" && a.id === action.admin.id));
    const suggested = supers.find((a) => a.subject === "step") ?? supers[0];

    const submit = async ({login, subject, provisioner, type}: Values) => {
        try {
            await change.mutateAsync({
                login, change: action.action === "add" ? {action: "add", subject: subject.trim(), provisioner, type} : action,
            });
            message.success(DONE[action.action]);
            onSaved();
        } catch {
            // shown below the form
        }
    };

    return (
        <Form layout="vertical" onFinish={submit} initialValues={{
            type: "ADMIN", login: {subject: suggested?.subject, provisioner: suggested?.provisioner},
        }}>
            {isAdd ? (
                <>
                    <Form.Item name="subject" label="Name" rules={[{required: true, whitespace: true}]}
                               extra="Whoever obtains a certificate for this name through the provisioner below becomes the administrator. TinyPKI refuses to issue such certificates, and the name can't be used while earlier ones haven't expired.">
                        <Input autoComplete="off"/>
                    </Form.Item>
                    <Form.Item name="provisioner" label="Signs in with the provisioner" rules={[{required: true}]}>
                        <Select options={(provisioners ?? []).filter((p) => p.in_step_ca && p.type !== "ACME")
                            .map((p) => ({value: p.name}))}/>
                    </Form.Item>
                    <Form.Item name="type" label="Type" extra="Only super administrators can manage other administrators.">
                        <Radio.Group options={Object.entries(TYPES).map(([value, label]) => ({value, label}))}/>
                    </Form.Item>
                </>
            ) : (
                <Typography.Paragraph>
                    {action.action === "remove"
                        ? <><strong>{action.admin.subject}</strong> will no longer be able to manage Step CA.</>
                        : <><strong>{action.admin.subject}</strong> will become: {TYPES[action.type].toLowerCase()}.</>}
                </Typography.Paragraph>
            )}
            <Card size="small" title="Super administrator's credentials" style={{marginBottom: 24}}>
                <Typography.Paragraph type="secondary">
                    TinyPKI's own access to Step CA doesn't include managing administrators. The password is used once and
                    isn't stored.
                </Typography.Paragraph>
                <Form.Item name={["login", "subject"]} label="Name" rules={[{required: true, whitespace: true}]}>
                    <Input autoComplete="off"/>
                </Form.Item>
                <Form.Item name={["login", "provisioner"]} label="Provisioner" rules={[{required: true, whitespace: true}]}>
                    <Input autoComplete="off"/>
                </Form.Item>
                <Form.Item name={["login", "password"]} label="Provisioner's password" rules={[{required: true}]}
                           extra="For the bundled Step CA, the initial one is in the file /run/secrets/ca/password in the ca container.">
                    <Input.Password autoComplete="new-password"/>
                </Form.Item>
            </Card>
            <Flex vertical gap={16}>
                {change.error && <Alert type="error" showIcon title={change.error.message}/>}
                <Button type="primary" danger={action.action === "remove"} htmlType="submit" loading={change.isPending} block>
                    {TITLES[action.action]}
                </Button>
            </Flex>
        </Form>
    );
}

function Content({adding, onClose}: { adding: boolean; onClose: () => void }) {
    const {data, error, isPending, refetch} = useStepAdmins();
    const [action, setAction] = useState<Action | null>(null);
    const current: Action | null = adding ? {action: "add"} : action;
    const superCount = data?.filter((a) => a.type === "SUPER_ADMIN").length ?? 0;

    const close = () => {
        setAction(null);
        onClose();
    };

    const obstacle = (o: StepAdmin) => o.is_own ? "TinyPKI manages Step CA as this administrator"
        : o.type === "SUPER_ADMIN" && superCount < 2 ? "The last super administrator" : null;

    const columns: TableColumnsType<StepAdmin> = [
        {
            title: "Name", dataIndex: "subject", sorter: (a, b) => a.subject.localeCompare(b.subject),
            render: (subject: string, o) => <Flex gap={8}>{subject}{o.is_own && <Tag color="processing">TinyPKI</Tag>}</Flex>,
        },
        {title: "Provisioner", dataIndex: "provisioner", render: (name: string | null) => name ?? "—"},
        {
            title: "Type", dataIndex: "type",
            render: (type: StepAdminType) => <Tag color={type === "SUPER_ADMIN" ? "gold" : undefined}>{TYPES[type]}</Tag>,
        },
        {
            key: "actions", width: 100,
            render: (_, o) => {
                const other = o.type === "ADMIN" ? "SUPER_ADMIN" : "ADMIN";

                return (
                    <Flex>
                        <Tooltip title={obstacle(o) ?? `Change to ${TYPES[other].toLowerCase()}`}>
                            <Button type="text" icon={<SwapOutlined/>} disabled={obstacle(o) !== null}
                                    aria-label={`Change type of ${o.subject}`}
                                    onClick={() => setAction({action: "type", admin: o, type: other})}/>
                        </Tooltip>
                        <Tooltip title={obstacle(o) ?? "Remove"}>
                            <Button type="text" danger icon={<DeleteOutlined/>} disabled={obstacle(o) !== null}
                                    aria-label={`Remove ${o.subject}`} onClick={() => setAction({action: "remove", admin: o})}/>
                        </Tooltip>
                    </Flex>
                );
            },
        },
    ];

    return (
        <>
            <QueryError error={error} onRetry={() => void refetch()}/>
            <Card styles={{body: {padding: 0}}}>
                <Table size="middle" rowKey="id" columns={columns} dataSource={data} loading={isPending} scroll={{x: 560}}
                       pagination={false}/>
            </Card>
            <Drawer open={current !== null} size={480} destroyOnHidden title={current && TITLES[current.action]} onClose={close}>
                {current && <ChangeForm action={current} admins={data ?? []} onSaved={close}/>}
            </Drawer>
        </>
    );
}

export default function StepAdmins() {
    const {data} = useStepAdmins();
    const [adding, setAdding] = useState(false);

    return (
        <Page
            title="CA administrators"
            description="Administrators of Step CA itself, who configure it with Step CLI. They aren't administrators of this panel."
            actions={
                <Button type="primary" icon={<PlusOutlined/>} disabled={!data} onClick={() => setAdding(true)}>
                    Add administrator
                </Button>
            }
        >
            <ManagedOnly><Content adding={adding} onClose={() => setAdding(false)}/></ManagedOnly>
        </Page>
    );
}
