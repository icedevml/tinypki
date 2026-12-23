import {DeleteOutlined, EditOutlined, PlusOutlined} from "@ant-design/icons";
import {
    Alert, App, Button, Card, Checkbox, Drawer, Flex, Form, Input, Modal, Radio, Table, type TableColumnsType, Tooltip,
    Typography,
} from "antd";
import {useState} from "react";

import {useDeleteWebhook, useSaveWebhook} from "../api/queries";
import type {Webhook, WebhookAuth} from "../api/types";
import {ConfirmModal} from "./ConfirmModal";

const KINDS: Record<string, string> = {ENRICHING: "Enriching", AUTHORIZING: "Authorizing"};
const CERT_TYPES: Record<string, string> = {ALL: "All", X509: "X.509", SSH: "SSH"};
const AUTH: Record<Webhook["auth"], string> = {none: "None", bearer: "Bearer token", basic: "Password"};

interface Values {
    name: string;
    url: string;
    kind: string;
    cert_type: string;
    disable_tls_client_auth: boolean;
    auth: "keep" | WebhookAuth["type"];
    token?: string;
    username?: string;
    password?: string;
}

const authFromForm = (values: Values): WebhookAuth | null => {
    switch (values.auth) {
        case "keep":
            return null;
        case "none":
            return {type: "none"};
        case "bearer":
            return {type: "bearer", token: values.token ?? ""};
        case "basic":
            return {type: "basic", username: values.username ?? "", password: values.password ?? ""};
    }
};

function WebhookForm({provisioner, webhook, isAcme, onSaved}: {
    provisioner: string; webhook: Webhook | null; isAcme: boolean; onSaved: (secret: string | null) => void;
}) {
    const {message} = App.useApp();
    const save = useSaveWebhook();
    const [form] = Form.useForm<Values>();
    const auth = Form.useWatch("auth", form);

    const submit = async (values: Values) => {
        const {name, url, kind, cert_type, disable_tls_client_auth} = values;

        try {
            const secret = await save.mutateAsync({
                provisioner, name: webhook?.name ?? name.trim(), isNew: !webhook,
                settings: {url, kind, cert_type, disable_tls_client_auth, auth: authFromForm(values)},
            });
            message.success("Webhook saved");
            onSaved(secret);
        } catch {
            // shown below the form
        }
    };

    const hasCredentials = webhook && webhook.auth !== "none";

    return (
        <Form form={form} layout="vertical" onFinish={submit} initialValues={{
            name: webhook?.name, url: webhook?.url, kind: webhook?.kind ?? "ENRICHING",
            cert_type: webhook?.cert_type ?? (isAcme ? "X509" : "ALL"),
            disable_tls_client_auth: webhook?.disable_tls_client_auth ?? false,
            auth: hasCredentials ? "keep" : "none",
        }}>
            <Form.Item name="name" label="Name"
                       rules={[{required: true}, {pattern: /^[A-Za-z][\w-]*$/, message: "Letters, digits, - and _ only, starting with a letter."}]}
                       extra="Templates access the response as .Webhooks.<name>.">
                <Input disabled={!!webhook} autoComplete="off"/>
            </Form.Item>
            <Form.Item name="url" label="URL" rules={[{required: true, whitespace: true}, {pattern: /^\s*https:\/\//, message: "Has to start with https://."}]}
                       extra="May contain template expressions, e.g. {{ .Token.sub }}.">
                <Input autoComplete="off" placeholder="https://"/>
            </Form.Item>
            <Form.Item name="kind" label="Kind" rules={[{required: true}]}>
                <Radio.Group vertical options={[
                    {value: "ENRICHING", label: "Enriching: called before the certificate is created; can refuse, and returns data for the template"},
                    {value: "AUTHORIZING", label: "Authorizing: called with the finished certificate, before it's signed; can refuse"},
                ]}/>
            </Form.Item>
            <Form.Item name="cert_type" label="Certificates">
                <Radio.Group optionType="button"
                             options={Object.entries(CERT_TYPES).map(([value, label]) => ({value, label}))}/>
            </Form.Item>
            <Form.Item name="auth" label="Credentials sent to the server">
                <Radio.Group options={[
                    ...(hasCredentials ? [{value: "keep", label: "Keep current"}] : []),
                    {value: "none", label: "None"}, {value: "bearer", label: "Bearer token"}, {value: "basic", label: "User and password"},
                ]}/>
            </Form.Item>
            {auth === "bearer" && (
                <Form.Item name="token" label="Token" rules={[{required: true}]}>
                    <Input.Password autoComplete="new-password"/>
                </Form.Item>
            )}
            {auth === "basic" && (
                <>
                    <Form.Item name="username" label="User" rules={[{required: true, whitespace: true}]}>
                        <Input autoComplete="off"/>
                    </Form.Item>
                    <Form.Item name="password" label="Password" rules={[{required: true}]}>
                        <Input.Password autoComplete="new-password"/>
                    </Form.Item>
                </>
            )}
            <Form.Item name="disable_tls_client_auth" valuePropName="checked">
                <Checkbox>Don't present Step CA's client certificate to the server</Checkbox>
            </Form.Item>
            <Flex vertical gap={16}>
                {save.error && <Alert type="error" showIcon title={save.error.message}/>}
                <Button type="primary" htmlType="submit" loading={save.isPending} block>Save webhook</Button>
            </Flex>
        </Form>
    );
}

export function Webhooks({provisioner, webhooks, isAcme}: { provisioner: string; webhooks: Webhook[]; isAcme: boolean }) {
    const {message} = App.useApp();
    const remove = useDeleteWebhook();
    const [editing, setEditing] = useState<Webhook | "new" | null>(null);
    const [deleting, setDeleting] = useState<Webhook | null>(null);
    const [secret, setSecret] = useState<string | null>(null);

    const columns: TableColumnsType<Webhook> = [
        {title: "Name", dataIndex: "name"},
        {title: "URL", dataIndex: "url", render: (url: string) => <span style={{wordBreak: "break-all"}}>{url}</span>},
        {title: "Kind", dataIndex: "kind", render: (kind: string) => KINDS[kind] ?? kind},
        {title: "Certificates", dataIndex: "cert_type", render: (type: string) => CERT_TYPES[type] ?? type},
        {title: "Credentials", dataIndex: "auth", render: (auth: Webhook["auth"]) => AUTH[auth]},
        {
            key: "actions", width: 100,
            render: (_, o) => (
                <Flex>
                    <Tooltip title="Edit">
                        <Button type="text" icon={<EditOutlined/>} aria-label={`Edit ${o.name}`}
                                disabled={!(o.kind in KINDS)} onClick={() => setEditing(o)}/>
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
        <Card title="Webhooks" styles={{body: {padding: 0}}}
              extra={<Button size="small" icon={<PlusOutlined/>} onClick={() => setEditing("new")}>Add webhook</Button>}>
            <Table size="middle" rowKey="name" columns={columns} dataSource={webhooks} pagination={false} scroll={{x: 640}}
                   locale={{emptyText: "No webhooks. Step CA can ask your own server about each certificate before it's issued."}}/>
            <Drawer open={editing !== null} size={520} destroyOnHidden onClose={() => setEditing(null)}
                    title={editing === "new" ? "Add webhook" : "Edit webhook"}>
                <WebhookForm provisioner={provisioner} webhook={editing === "new" ? null : editing} isAcme={isAcme}
                             onSaved={(newSecret) => {
                                 setEditing(null);
                                 setSecret(newSecret);
                             }}/>
            </Drawer>
            <Modal open={secret !== null} title="Webhook signing secret" onCancel={() => setSecret(null)}
                   mask={{closable: false}} footer={<Button type="primary" onClick={() => setSecret(null)}>Done</Button>}>
                <Typography.Paragraph>
                    Copy it now, it won't be shown again. Your server verifies with it that requests come from Step CA:
                    the X-Smallstep-Signature header is the hexadecimal HMAC-SHA256 of the request's body, with the
                    Base64-decoded secret as the key.
                </Typography.Paragraph>
                <Typography.Paragraph code copyable className="mono" style={{wordBreak: "break-all"}}>{secret}</Typography.Paragraph>
            </Modal>
            {deleting && (
                <ConfirmModal open title={`Delete webhook ${deleting.name}?`} okText="Delete" expected={deleting.name}
                              onClose={() => setDeleting(null)}
                              onConfirm={async () => {
                                  await remove.mutateAsync({provisioner, name: deleting.name});
                                  message.success("Webhook deleted");
                              }}>
                    <Typography.Paragraph>
                        Certificates will be issued without asking this server, and templates won't get its data.
                    </Typography.Paragraph>
                </ConfirmModal>
            )}
        </Card>
    );
}
