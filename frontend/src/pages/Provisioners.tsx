import {DeleteOutlined, PlusOutlined} from "@ant-design/icons";
import {
    Alert, App, Button, Card, Checkbox, Drawer, Flex, Form, Input, Table, type TableColumnsType, Tag, Tooltip, Typography,
} from "antd";
import {useState} from "react";

import {useCreateProvisioner, useDeleteProvisioner, useProvisioners} from "../api/queries";
import type {Provisioner} from "../api/types";
import {ConfirmModal} from "../components/ConfirmModal";
import {Page, QueryError} from "../components/Page";
import {TimeText} from "../components/TimeText";

function ProvisionerForm({isFirst, onSaved}: { isFirst: boolean; onSaved: () => void }) {
    const {message} = App.useApp();
    const create = useCreateProvisioner();

    const submit = async (values: { name: string; password: string; make_default: boolean }) => {
        try {
            await create.mutateAsync({...values, name: values.name.trim()});
            message.success("Provisioner added");
            onSaved();
        } catch {
            // shown below the form
        }
    };

    return (
        <Form layout="vertical" onFinish={submit} initialValues={{make_default: isFirst}}>
            <Form.Item name="name" label="Name" rules={[{required: true, whitespace: true}]}
                       extra="A JWK provisioner that already exists in Step CA.">
                <Input autoComplete="off"/>
            </Form.Item>
            <Form.Item name="password" label="Password" rules={[{required: true}]}
                       extra="Decrypts the provisioner's key. TinyPKI stores the key, encrypted, and not the password.">
                <Input.Password autoComplete="new-password"/>
            </Form.Item>
            <Form.Item name="make_default" valuePropName="checked"
                       extra={isFirst ? "The first provisioner is always the default one." : "Used to revoke certificates."}>
                <Checkbox disabled={isFirst}>Make it the default provisioner</Checkbox>
            </Form.Item>
            <Flex vertical gap={16}>
                {create.error && <Alert type="error" showIcon title={create.error.message}/>}
                <Button type="primary" htmlType="submit" loading={create.isPending} block>Add provisioner</Button>
            </Flex>
        </Form>
    );
}

export default function Provisioners() {
    const {message} = App.useApp();
    const {data, error, isPending, refetch} = useProvisioners();
    const deleteProvisioner = useDeleteProvisioner();
    const [adding, setAdding] = useState(false);
    const [deleting, setDeleting] = useState<Provisioner | null>(null);

    const columns: TableColumnsType<Provisioner> = [
        {
            title: "Name", dataIndex: "name", sorter: (a, b) => a.name.localeCompare(b.name),
            render: (name: string, o) => <Flex gap={8}>{name}{o.is_default && <Tag color="processing">Default</Tag>}</Flex>,
        },
        {title: "Registered", dataIndex: "registered_at", render: (value: string) => <TimeText value={value}/>},
        {
            key: "actions", width: 60,
            render: (_, o) => (
                <Tooltip title="Delete">
                    <Button type="text" danger icon={<DeleteOutlined/>} aria-label={`Delete ${o.name}`}
                            onClick={() => setDeleting(o)}/>
                </Tooltip>
            ),
        },
    ];

    return (
        <Page
            title="Provisioners"
            description="JWK provisioners of Step CA whose keys TinyPKI holds, encrypted in its database. TinyPKI needs at least one to issue and revoke certificates."
            actions={
                <Button type="primary" icon={<PlusOutlined/>} disabled={!data} onClick={() => setAdding(true)}>
                    Add provisioner
                </Button>
            }
        >
            <QueryError error={error} onRetry={() => void refetch()}/>
            <Card styles={{body: {padding: 0}}}>
                <Table size="middle" rowKey="name" columns={columns} dataSource={data} loading={isPending} scroll={{x: 480}}
                       pagination={false} locale={{emptyText: "No provisioners."}}/>
            </Card>
            <Drawer open={adding} size={440} destroyOnHidden title="Add provisioner" onClose={() => setAdding(false)}>
                <ProvisionerForm isFirst={data?.length === 0} onSaved={() => setAdding(false)}/>
            </Drawer>
            {deleting && (
                <ConfirmModal
                    open
                    title={`Delete provisioner ${deleting.name}?`}
                    okText="Delete"
                    expected={deleting.name}
                    onClose={() => setDeleting(null)}
                    onConfirm={async () => {
                        await deleteProvisioner.mutateAsync(deleting.name);
                        message.success("Provisioner deleted");
                    }}
                >
                    <Typography.Paragraph>
                        TinyPKI will forget the provisioner's key. The provisioner itself stays in Step CA. Client
                        certificates issued through it will no longer sign in to this panel.
                    </Typography.Paragraph>
                </ConfirmModal>
            )}
        </Page>
    );
}
