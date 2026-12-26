import {DeleteOutlined, EditOutlined, PlusOutlined} from "@ant-design/icons";
import {
    Alert, App, Button, Card, Collapse, Drawer, Flex, Form, Input, Select, Switch, Table, type TableColumnsType, Tag, Tooltip,
    Typography,
} from "antd";
import {useState} from "react";
import {Link} from "react-router";

import {useAccessGroups, useDeleteService, useSaveService, useServices, useStepProvisioners} from "../api/queries";
import type {Service, ServiceSettings} from "../api/types";
import {ConfirmModal} from "../components/ConfirmModal";
import {Page, QueryError} from "../components/Page";
import {TurnedOffAlerts, useTurnedOff} from "../components/TurnedOff";
import {settingsOf, toServiceSettings} from "../lib/gateway";

type FormValues = ServiceSettings & { name: string };

const NEW_SERVICE = {
    enabled: true, send_identity: false, foreign_requests: false, collaborators: [], groups: [], provisioners: null, upstream_host: null,
    upstream_ca: null,
};

function ServiceForm({service, onSaved}: { service: Service | null; onSaved: () => void }) {
    const {message} = App.useApp();
    const {data: groups} = useAccessGroups();
    const {data: provisioners} = useStepProvisioners();
    const save = useSaveService();
    const [form] = Form.useForm<FormValues>();
    const upstream = Form.useWatch("upstream", form);
    const collaborators = Form.useWatch("collaborators", form);
    const chosen = Form.useWatch("groups", form);
    const trusted = Form.useWatch("provisioners", form);
    const acme = provisioners?.filter((o) => o.type === "ACME" && trusted?.includes(o.name)).map((o) => o.name) ?? [];

    const submit = async ({name, ...settings}: FormValues) => {
        try {
            const saved = await save.mutateAsync({
                name: service?.name ?? name.trim(), isNew: !service, settings: toServiceSettings(settings),
            });

            if (saved.problem) {
                message.warning(saved.problem, 10);
            } else {
                message.success(service ? "Service updated" : "Service published. It takes a few seconds until it's available.");
            }
            onSaved();
        } catch {
            // shown below the form
        }
    };

    return (
        <Form<FormValues> form={form} layout="vertical" onFinish={() => submit(form.getFieldsValue(true) as FormValues)}
                          initialValues={service ? {name: service.name, ...settingsOf(service)} : NEW_SERVICE}>
            <Form.Item name="name" label="Name" rules={[{required: true, whitespace: true}]}
                       extra="Collaborators see it in the list of their services.">
                <Input disabled={!!service} autoComplete="off" placeholder="Grafana"/>
            </Form.Item>
            <Form.Item name="hostname" label="Public hostname" rules={[{required: true, whitespace: true}]}
                       extra="Add it to DNS, with the address that services are published on. It is usually not the panel's.">
                <Input autoComplete="off" placeholder="grafana.example.com"/>
            </Form.Item>
            <Form.Item name="upstream" label="Internal address"
                       rules={[{required: true, whitespace: true},
                           {pattern: /^\s*https?:\/\/[^/]+\/?\s*$/i, message: "Enter http:// or https://, a host and optionally a port"}]}
                       extra="Where TinyPKI's reverse proxy reaches the service. Make sure that nobody else can reach it there.">
                <Input autoComplete="off" placeholder="http://10.0.0.5:3000"/>
            </Form.Item>
            <Typography.Title level={5}>Who can use it</Typography.Title>
            <Form.Item name="groups" label="Groups"
                       extra={groups?.length === 0 && <>Create one on the page <Link to="/access-groups">Access groups</Link>.</>}>
                <Select mode="multiple" options={groups?.map(({name}) => ({value: name, label: name}))}/>
            </Form.Item>
            <Form.Item name="collaborators" label="Collaborators" extra="E-mail addresses or DNS names among the alternative names of their certificates. Enter adds one.">
                <Select mode="tags" open={false} suffixIcon={null} tokenSeparators={[","]} placeholder="janusz@example.com"/>
            </Form.Item>
            {!collaborators?.length && !chosen?.length && (
                <Alert type="info" showIcon style={{marginBottom: 24}} title="Nobody can use the service until you choose somebody"/>
            )}
            <Collapse style={{marginBottom: 24}} items={[{
                key: "more", label: "More settings", forceRender: true, children: <>
                    <Form.Item name="provisioners" label="Accepted provisioners"
                               extra="Only their certificates count, whatever name is in them. Empty: the ones allowed for signing in to this panel.">
                        <Select mode="multiple" allowClear options={provisioners?.map(({name}) => ({value: name, label: name}))}/>
                    </Form.Item>
                    {acme.length > 0 && (
                        <Alert type="warning" showIcon style={{marginBottom: 24}} title={`Anybody can get a certificate from ${acme.join(", ")}`}
                               description="ACME gives certificates to everybody who controls a DNS name. Only allow names that you control."/>
                    )}
                    <Form.Item name="send_identity" valuePropName="checked" label="Tell the service who it is"
                               extra="In the headers Remote-User, Remote-Name, Remote-Email and Remote-Groups. Only for a service that signs users in with them, and that nobody can reach past the reverse proxy.">
                        <Switch/>
                    </Form.Item>
                    <Form.Item name="foreign_requests" valuePropName="checked" label="Accept requests from other websites"
                               extra="Only if something doesn't work without it, such as signing in with SAML. Any website that somebody with access opens could then use the service as them, if it has no protection of its own.">
                        <Switch/>
                    </Form.Item>
                    <Form.Item name="upstream_host" label="Host header" extra="If the service only answers under its internal name. Empty: the public hostname.">
                        <Input autoComplete="off" placeholder="grafana.lan"/>
                    </Form.Item>
                    {/* kept while hidden, because it's sent back */}
                    <div hidden={!upstream?.trim().toLowerCase().startsWith("https://")}>
                        <Form.Item name="upstream_ca" label="CA of the internal address"
                                   extra="PEM. Verifies the service's own certificate, which has to be for the host in the internal address. Empty: public CAs.">
                            <Input.TextArea className="mono" autoSize={{minRows: 3, maxRows: 10}} spellCheck={false}/>
                        </Form.Item>
                    </div>
                    <Form.Item name="enabled" valuePropName="checked" label="Published" style={{marginBottom: 0}}>
                        <Switch/>
                    </Form.Item>
                </>,
            }]}/>
            <Flex vertical gap={16}>
                {save.error && <Alert type="error" showIcon title={save.error.message}/>}
                <Button type="primary" htmlType="submit" loading={save.isPending} block>
                    {service ? "Save changes" : "Publish service"}
                </Button>
            </Flex>
        </Form>
    );
}

function Status({service, turnedOff}: { service: Service; turnedOff: boolean }) {
    if (turnedOff || !service.enabled) {
        return <Tag>Off</Tag>;
    }

    return service.problem
        ? <Tooltip title={service.problem}><Tag color="error">Not published</Tag></Tooltip>
        : <Tag color="success">Published</Tag>;
}

export default function Services() {
    const {message} = App.useApp();
    const {data, error, isPending, refetch} = useServices();
    const remove = useDeleteService();
    const turnedOff = useTurnedOff().includes("GATEWAY");
    const [editing, setEditing] = useState<{ open: boolean; service: Service | null }>({open: false, service: null});
    const [deleting, setDeleting] = useState<Service | null>(null);
    const close = () => setEditing((state) => ({...state, open: false}));

    const columns: TableColumnsType<Service> = [
        {
            title: "Name", dataIndex: "name", sorter: (a, b) => a.name.localeCompare(b.name),
            render: (name: string, o) => (
                <Flex vertical>
                    {name}
                    <a href={o.url} target="_blank" rel="noreferrer">{o.url.replace("https://", "")}</a>
                </Flex>
            ),
        },
        {title: "Internal address", dataIndex: "upstream", render: (url: string) => <Typography.Text className="mono">{url}</Typography.Text>},
        {
            title: "Who can use it", key: "access",
            render: (_, o) => o.groups.length || o.collaborators.length ? (
                <Flex gap={4} wrap>
                    {o.groups.map((name) => <Tag key={name} color="blue" style={{margin: 0}}>{name}</Tag>)}
                    {o.collaborators.map((name) => <Tag key={name} style={{margin: 0}}>{name}</Tag>)}
                </Flex>
            ) : "Nobody",
        },
        {title: "Status", key: "status", render: (_, o) => <Status service={o} turnedOff={turnedOff}/>},
        {
            key: "actions", width: 100, fixed: "right",
            render: (_, o) => (
                <Flex>
                    <Tooltip title="Edit">
                        <Button type="text" icon={<EditOutlined/>} aria-label={`Edit ${o.name}`} disabled={turnedOff}
                                onClick={() => setEditing({open: true, service: o})}/>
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
        <Page title="Services" description="Internal websites that collaborators can use from anywhere with their certificate. TinyPKI's reverse proxy checks every request, so revoking a certificate ends the access at once."
              actions={
                  <Button type="primary" icon={<PlusOutlined/>} disabled={turnedOff}
                          onClick={() => setEditing({open: true, service: null})}>
                      Publish service
                  </Button>
              }>
            <TurnedOffAlerts features={["GATEWAY"]} consequences="None of these can be used, and they can't be added or changed."/>
            <QueryError error={error} onRetry={() => void refetch()}/>
            <Card styles={{body: {padding: 0}}}>
                <Table size="middle" rowKey="name" columns={columns} dataSource={data} loading={isPending} scroll={{x: 860}}
                       pagination={false} locale={{emptyText: "No services."}}/>
            </Card>
            <Drawer open={editing.open} size={600} destroyOnHidden onClose={close}
                    title={editing.service ? `Edit ${editing.service.name}` : "Publish a service"}>
                <ServiceForm service={editing.service} onSaved={close}/>
            </Drawer>
            <ConfirmModal open={!!deleting} title={`Delete service ${deleting?.name}?`} okText="Delete"
                          expected={deleting?.name ?? ""} onClose={() => setDeleting(null)}
                          onConfirm={async () => {
                              await remove.mutateAsync(deleting!.name);
                              message.success("Service deleted");
                          }}>
                <Typography.Paragraph>It won't be available at {deleting?.hostname} any more. The service itself isn't affected.</Typography.Paragraph>
            </ConfirmModal>
        </Page>
    );
}
