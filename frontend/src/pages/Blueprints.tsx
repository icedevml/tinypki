import {DeleteOutlined, EditOutlined, PlusOutlined} from "@ant-design/icons";
import {
    Alert, App, Button, Card, Checkbox, Drawer, Flex, Form, Input, Radio, Select, Space, Table, type TableColumnsType,
    Tag, Tooltip, Typography,
} from "antd";
import {useState} from "react";
import {Link} from "react-router";

import {useBlueprints, useDeleteBlueprint, useKeyAlgorithms, useProvisioners, useSaveBlueprint} from "../api/queries";
import type {Blueprint, SubjectMode} from "../api/types";
import {ConfirmModal} from "../components/ConfirmModal";
import {DurationInput} from "../components/DurationInput";
import {Page, QueryError} from "../components/Page";
import {AdminTag} from "../components/Tags";
import {formatDuration} from "../lib/duration";

const SUBJECT_MODES: Record<SubjectMode, { label: string; description: string }> = {
    SIMPLE_EMAIL: {label: "E-mail", description: "Every certificate contains a single e-mail address"},
    SIMPLE_DNS: {label: "DNS name", description: "Every certificate contains a single DNS name"},
    DEFAULT: {label: "Custom", description: "Enter the common name and alternative names for each certificate"},
};

const GO_DURATION = /^[+-]?((\d+\.?\d*|\d*\.\d+)(ns|us|µs|ms|s|m|h))+$|^[+-]?0$/;

const NEW_BLUEPRINT = {
    invitation_validity: "7d",
    not_before: "-1m",
    not_after: "2y",
    keygen_flow: "CLIENT_SIDE",
    subject_mode: "SIMPLE_EMAIL",
    grants_admin: false,
} as const;

function BlueprintForm({blueprint, onSaved}: { blueprint: Blueprint | null; onSaved: () => void }) {
    const {message} = App.useApp();
    const {data: provisioners} = useProvisioners();
    const {data: algorithms} = useKeyAlgorithms();
    const save = useSaveBlueprint();

    if (!provisioners || !algorithms) {
        return null;
    }

    const submit = async ({name, ...settings}: Blueprint) => {
        try {
            await save.mutateAsync({name: blueprint?.name ?? name.trim(), isNew: !blueprint, settings});
            message.success(blueprint ? "Blueprint updated" : "Blueprint created");
            onSaved();
        } catch {
            // shown below the form
        }
    };

    return (
        <Form<Blueprint> layout="vertical" onFinish={submit} initialValues={blueprint ?? {
            ...NEW_BLUEPRINT,
            provisioner_name: (provisioners.find((o) => o.is_default) ?? provisioners[0])?.name,
            key_algorithm: algorithms[0],
        }}>
            <Form.Item name="name" label="Name" rules={[{required: true, whitespace: true}]}>
                <Input disabled={!!blueprint} autoComplete="off"/>
            </Form.Item>
            <Form.Item name="provisioner_name" label="Provisioner" rules={[{required: true}]}>
                <Select options={provisioners.map(({name}) => ({value: name, label: name}))}/>
            </Form.Item>
            <Form.Item name="grants_admin" valuePropName="checked" dependencies={["provisioner_name"]}
                       extra="Whoever is invited with this blueprint becomes a TinyPKI administrator: the common name, or else the first DNS or e-mail name, is their identity. Applies to new invitations."
                       rules={[({getFieldValue}) => ({
                           validator: async (_, checked: boolean) => {
                               const provisioner = provisioners.find((o) => o.name === getFieldValue("provisioner_name"));

                               if (checked && provisioner && !provisioner.allows_sign_in) {
                                   throw new Error("Certificates of this provisioner can't sign in to TinyPKI. Choose another one, or allow it on the provisioner's page.");
                               }
                           },
                       })]}>
                <Checkbox>For administrators of this panel</Checkbox>
            </Form.Item>
            <Form.Item name="subject_mode" label="Subject" rules={[{required: true}]}>
                <Radio.Group>
                    <Space orientation="vertical">
                        {Object.entries(SUBJECT_MODES).map(([value, {label, description}]) => (
                            <Radio key={value} value={value}>
                                {label} <Typography.Text type="secondary">· {description}</Typography.Text>
                            </Radio>
                        ))}
                    </Space>
                </Radio.Group>
            </Form.Item>
            <Form.Item name="key_algorithm" label="Key algorithm" rules={[{required: true}]}>
                <Select showSearch options={algorithms.map((value) => ({value, label: value}))}/>
            </Form.Item>
            <Form.Item name="keygen_flow" label="Private key" rules={[{required: true}]}>
                <Radio.Group>
                    <Space orientation="vertical">
                        <Radio value="CLIENT_SIDE">Generated in the user's browser (recommended)</Radio>
                        <Radio value="SERVER_SIDE">Generated on the server (discouraged)</Radio>
                    </Space>
                </Radio.Group>
            </Form.Item>
            <Form.Item name="invitation_validity" label="Invitation validity" rules={[{required: true}]}
                       extra="How long an invitation can be redeemed.">
                <DurationInput/>
            </Form.Item>
            <Form.Item name="not_after" label="Default certificate validity" rules={[{required: true}]}
                       extra="Counted from the moment the user redeems the invitation.">
                <DurationInput/>
            </Form.Item>
            <Form.Item name="not_before" label="Certificate backdating"
                       rules={[{required: true}, {pattern: GO_DURATION, message: "Enter a duration, e.g. -1m or -1h30m"}]}
                       extra="Shifts the start of the certificate's validity, so that clients with a slow clock accept it right away.">
                <Input style={{width: 160}} autoComplete="off"/>
            </Form.Item>
            <Flex vertical gap={16}>
                {save.error && <Alert type="error" showIcon title={save.error.message}/>}
                <Button type="primary" htmlType="submit" loading={save.isPending} block>
                    {blueprint ? "Save changes" : "Create blueprint"}
                </Button>
            </Flex>
        </Form>
    );
}

export default function Blueprints() {
    const {message} = App.useApp();
    const {data, error, isPending, refetch} = useBlueprints();
    const {data: provisioners} = useProvisioners();
    const deleteBlueprint = useDeleteBlueprint();
    const [editing, setEditing] = useState<{ open: boolean; blueprint: Blueprint | null }>({open: false, blueprint: null});
    const [deleting, setDeleting] = useState<Blueprint | null>(null);
    const close = () => setEditing((state) => ({...state, open: false}));

    const columns: TableColumnsType<Blueprint> = [
        {
            title: "Name", dataIndex: "name", sorter: (a, b) => a.name.localeCompare(b.name),
            render: (name: string, o) => <Flex gap={6} wrap align="center">{name}{o.grants_admin && <AdminTag/>}</Flex>,
        },
        {title: "Provisioner", dataIndex: "provisioner_name"},
        {title: "Subject", dataIndex: "subject_mode", render: (mode: SubjectMode) => SUBJECT_MODES[mode].label},
        {title: "Key algorithm", dataIndex: "key_algorithm"},
        {
            title: "Private key", dataIndex: "keygen_flow",
            render: (flow: string) => flow === "CLIENT_SIDE" ? <Tag>In browser</Tag> : <Tag color="warning">On server</Tag>,
        },
        {title: "Cert. validity", dataIndex: "not_after", render: formatDuration},
        {
            key: "actions", width: 100, fixed: "right",
            render: (_, o) => (
                <Flex>
                    <Tooltip title="Edit">
                        <Button type="text" icon={<EditOutlined/>} aria-label={`Edit ${o.name}`}
                                onClick={() => setEditing({open: true, blueprint: o})}/>
                    </Tooltip>
                    <Tooltip title="Delete">
                        <Button type="text" danger icon={<DeleteOutlined/>} aria-label={`Delete ${o.name}`}
                                onClick={() => setDeleting(o)}/>
                    </Tooltip>
                </Flex>
            ),
        },
    ];

    return (
        <Page
            title="Blueprints"
            description="A blueprint defines what certificates created from an invitation look like: their key, subject and validity, and whether they give access to this panel."
            actions={
                <Button type="primary" icon={<PlusOutlined/>} disabled={!provisioners?.length}
                        onClick={() => setEditing({open: true, blueprint: null})}>
                    New blueprint
                </Button>
            }
        >
            {provisioners?.length === 0 && (
                <Alert type="warning" showIcon title="Register a provisioner first"
                       description={<>Blueprints issue certificates through a <Link to="/provisioners">provisioner</Link>.</>}/>
            )}
            <QueryError error={error} onRetry={() => void refetch()}/>
            <Card styles={{body: {padding: 0}}}>
                <Table size="middle" rowKey="name" columns={columns} dataSource={data} loading={isPending} scroll={{x: 900}}
                       pagination={false} locale={{emptyText: "No blueprints."}}/>
            </Card>
            <Drawer open={editing.open} size={520} destroyOnHidden onClose={close}
                    title={editing.blueprint ? `Edit ${editing.blueprint.name}` : "New blueprint"}>
                <BlueprintForm blueprint={editing.blueprint} onSaved={close}/>
            </Drawer>
            {deleting && (
                <ConfirmModal
                    open
                    title={`Delete blueprint ${deleting.name}?`}
                    okText="Delete"
                    expected={deleting.name}
                    onClose={() => setDeleting(null)}
                    onConfirm={async () => {
                        await deleteBlueprint.mutateAsync(deleting.name);
                        message.success("Blueprint deleted");
                    }}
                >
                    <Typography.Paragraph>A blueprint that has been used for an invitation can't be deleted.</Typography.Paragraph>
                </ConfirmModal>
            )}
        </Page>
    );
}
