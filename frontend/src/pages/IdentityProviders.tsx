import {DeleteOutlined, EditOutlined, ExperimentOutlined, PlusOutlined} from "@ant-design/icons";
import {
    Alert, App, Button, Card, Checkbox, Drawer, Flex, Form, Input, Select, Skeleton, Table, type TableColumnsType, Tag, Tooltip, Typography,
} from "antd";
import {useState} from "react";
import {useSearchParams} from "react-router";

import {
    useDeleteIdentityProvider, useIdentityProviders, useIdentityProviderTest, useIdentityProviderUsage,
    useSaveIdentityProvider, useTestIdentityProvider,
} from "../api/queries";
import type {IdentityProvider, ProviderKind} from "../api/types";
import {ConfirmModal} from "../components/ConfirmModal";
import {Page, QueryError} from "../components/Page";
import {TurnedOffAlerts, useTurnedOff} from "../components/TurnedOff";
import {BUILT_IN_ATTRIBUTES, PRESETS} from "../lib/identityProviders";

const KINDS: Record<ProviderKind, string> = {OIDC: "OpenID Connect", OAUTH2: "OAuth 2.0"};

interface Pair {
    name: string;
    value: string;
}

interface FormValues {
    name: string;
    client_id: string;
    client_secret?: string;
    scopes?: string;
    issuer?: string;
    authorization_url?: string;
    token_url?: string;
    data_urls?: Pair[];
    mapping: Record<string, string | undefined>;
    custom?: Pair[];
}

const toPairs = (values: Record<string, string>): Pair[] => Object.entries(values).map(([name, value]) => ({name, value}));
const fromPairs = (pairs: Pair[] = []) => Object.fromEntries(pairs.map(({name, value}) => [name.trim(), value.trim()]));

function toForm({mapping, data_urls, ...provider}: Omit<IdentityProvider, "client_id"> & { client_id?: string }) {
    const entries = Object.entries(mapping);

    return {
        ...provider,
        data_urls: toPairs(data_urls),
        mapping: Object.fromEntries(entries.filter(([name]) => BUILT_IN_ATTRIBUTES.includes(name))),
        custom: toPairs(Object.fromEntries(entries.filter(([name]) => !BUILT_IN_ATTRIBUTES.includes(name)))),
    };
}

const HTTPS = {pattern: /^https:\/\//, message: "The address must start with https://"};
/** Presets have parts such as <organization> to be replaced. */
const COMPLETE = {
    validator: (_: unknown, value?: string) => {
        const part = value?.match(/<[^>]*>/);
        return part ? Promise.reject(new Error(`Replace ${part[0]}`)) : Promise.resolve();
    },
};
const NAME = {pattern: /^[a-z][a-z0-9_]*$/, message: "Use a-z, 0-9 and _"};

function PairList({name, addText, valuePlaceholder, rules = []}: {
    name: string; addText: string; valuePlaceholder: string; rules?: object[];
}) {
    return (
        <Form.List name={name}>
            {(fields, {add, remove}) => (
                <Flex vertical gap={8}>
                    {fields.map((field) => (
                        <Flex key={field.key} gap={8} align="flex-start">
                            <Form.Item name={[field.name, "name"]} style={{width: 120, margin: 0}}
                                       rules={[{required: true, message: "Enter a name"}, NAME]}>
                                <Input aria-label="Name" placeholder="name" autoComplete="off"/>
                            </Form.Item>
                            <Form.Item name={[field.name, "value"]} style={{flex: 1, margin: 0}}
                                       rules={[{required: true, whitespace: true, message: "Enter a value"}, ...rules]}>
                                <Input className="mono" aria-label="Value" placeholder={valuePlaceholder} autoComplete="off"/>
                            </Form.Item>
                            <Button type="text" icon={<DeleteOutlined/>} aria-label="Remove"
                                    onClick={() => remove(field.name)}/>
                        </Flex>
                    ))}
                    <Button type="dashed" icon={<PlusOutlined/>} onClick={() => add({name: "", value: ""})}>{addText}</Button>
                </Flex>
            )}
        </Form.List>
    );
}

function ProviderForm({provider, redirectUri, onSaved}: {
    provider: IdentityProvider | null; redirectUri: string; onSaved: () => void;
}) {
    const {message} = App.useApp();
    const [form] = Form.useForm<FormValues>();
    const save = useSaveIdentityProvider();
    const turnedOff = useTurnedOff();
    const [preset, setPreset] = useState(
        () => Object.keys(PRESETS).find((key) => !turnedOff.includes(PRESETS[key].settings.kind)) ?? "github");
    const kind = provider?.kind ?? PRESETS[preset].settings.kind;

    const choose = (key: string) => {
        setPreset(key);
        const {name, settings} = PRESETS[key];
        const {client_id, client_secret} = form.getFieldsValue();
        form.resetFields();
        form.setFieldsValue({...toForm({name, ...settings}), client_id, client_secret} as FormValues);
    };

    const submit = async (values: FormValues) => {
        const text = (value?: string) => value?.trim() || null;
        const mapping = Object.fromEntries(Object.entries(values.mapping)
            .flatMap(([name, value]) => value?.trim() ? [[name, value.trim()]] : []));

        try {
            await save.mutateAsync({
                name: provider?.name ?? values.name.trim(),
                isNew: !provider,
                settings: {
                    kind,
                    client_id: values.client_id.trim(),
                    client_secret: text(values.client_secret),
                    scopes: values.scopes?.trim() ?? "",
                    issuer: text(values.issuer),
                    authorization_url: text(values.authorization_url),
                    token_url: text(values.token_url),
                    data_urls: fromPairs(values.data_urls),
                    mapping: {...mapping, ...fromPairs(values.custom)},
                },
            });
            message.success("Identity provider saved. Test it before using it.");
            onSaved();
        } catch {
            // shown below the form
        }
    };

    const {name, settings, hint} = PRESETS[preset];

    return (
        <Form<FormValues> form={form} layout="vertical" onFinish={submit}
                          initialValues={toForm(provider ?? {name, ...settings})}>
            {!provider && (
                <Form.Item label="Service" htmlFor="preset" extra={hint}>
                    <Select id="preset" value={preset} onChange={choose}
                            options={Object.entries(PRESETS).map(([value, {label, settings: {kind}}]) => ({
                                value, label: turnedOff.includes(kind) ? `${label} (turned off)` : label,
                                disabled: turnedOff.includes(kind),
                            }))}/>
                </Form.Item>
            )}
            <Form.Item label="Redirect URI" extra="Register this address at the provider.">
                <Typography.Text className="mono" copyable>{redirectUri}</Typography.Text>
            </Form.Item>
            <Form.Item name="name" label="Name" rules={[{required: true, whitespace: true}]}
                       extra="Collaborators see it on the button for signing in.">
                <Input disabled={!!provider} autoComplete="off"/>
            </Form.Item>
            <Form.Item name="client_id" label="Client ID" rules={[{required: true, whitespace: true}]}>
                <Input autoComplete="off"/>
            </Form.Item>
            <Form.Item name="client_secret" label="Client secret" rules={[{required: !provider, whitespace: true}]}
                       extra={provider && "Leave it empty to keep the current one."}>
                <Input.Password autoComplete="new-password"/>
            </Form.Item>
            {kind === "OIDC" ? (
                <Form.Item name="issuer" label="Issuer" rules={[{required: true, whitespace: true}, HTTPS, COMPLETE]}>
                    <Input autoComplete="off"/>
                </Form.Item>
            ) : <>
                <Form.Item name="authorization_url" label="Authorization URL"
                           rules={[{required: true, whitespace: true}, HTTPS]}>
                    <Input autoComplete="off"/>
                </Form.Item>
                <Form.Item name="token_url" label="Token URL" rules={[{required: true, whitespace: true}, HTTPS]}>
                    <Input autoComplete="off"/>
                </Form.Item>
                <Form.Item label="User data" extra="Addresses of the provider's API. Expressions below use these names.">
                    <PairList name="data_urls" addText="Add address" valuePlaceholder="https://api.example.com/user"
                              rules={[HTTPS, COMPLETE]}/>
                </Form.Item>
            </>}
            <Form.Item name="scopes" label="Scopes">
                <Input autoComplete="off"/>
            </Form.Item>
            <Typography.Title level={5}>Mapping</Typography.Title>
            <Typography.Paragraph type="secondary">
                <a href="https://jmespath.org/tutorial.html" target="_blank" rel="noreferrer">JMESPath</a> expressions
                that find each attribute in the provider's data. Leave out what the provider doesn't have.
            </Typography.Paragraph>
            {kind === "OAUTH2" && (
                <Form.Item name={["mapping", "id"]} label="User id" rules={[{required: true, whitespace: true}]}
                           extra="Must never change or pass to another person: not a username or an e-mail address.">
                    <Input className="mono" autoComplete="off"/>
                </Form.Item>
            )}
            {([
                ["username", "Username", undefined],
                ["name", "Full name", "Users can usually change it to anything, so don't decide anything by it."],
                ["email", "E-mail address", undefined],
                ["email_verified", "E-mail address is verified", "If it's empty or not true, TinyPKI sends a code to the address."],
                ["groups", "Groups", undefined],
            ] as const).map(([key, label, extra]) => (
                <Form.Item key={key} name={["mapping", key]} label={label} extra={extra}>
                    <Input className="mono" autoComplete="off"/>
                </Form.Item>
            ))}
            <Form.Item label="Other attributes" extra="To be used in conditions of blueprints.">
                <PairList name="custom" addText="Add attribute" valuePlaceholder="expression"/>
            </Form.Item>
            <Flex vertical gap={16}>
                {save.error && <Alert type="error" showIcon title={save.error.message}/>}
                <Button type="primary" htmlType="submit" loading={save.isPending} block>Save</Button>
            </Flex>
        </Form>
    );
}

const Json = ({value}: { value: unknown }) =>
    <pre className="mono pem" style={{whiteSpace: "pre-wrap"}}>{JSON.stringify(value, null, 2)}</pre>;

function TestResult() {
    const {data, error} = useIdentityProviderTest(true);

    if (!data) {
        return error ? <QueryError error={error}/> : <Skeleton active/>;
    }

    return (
        <Flex vertical gap={20}>
            {data.error
                ? <Alert type="error" showIcon title={`Signing in with ${data.provider} failed`} description={data.error}/>
                : <Alert type="success" showIcon title={`Signing in with ${data.provider} works`}
                         description="Check that the attributes are what you expect. No certificate was issued."/>}
            {data.profile && <div>
                <Typography.Title level={5}>Attributes</Typography.Title>
                <Json value={data.profile}/>
            </div>}
            {data.data && <div>
                <Typography.Title level={5}>Data from the provider</Typography.Title>
                <Json value={data.data}/>
            </div>}
        </Flex>
    );
}

const count = (n: number, noun: string) => `${n} ${noun}${n === 1 ? "" : "s"}`;

function DeleteProvider({name, onClose}: { name: string; onClose: () => void }) {
    const {message} = App.useApp();
    const {data: usage, error} = useIdentityProviderUsage(name);
    const deleteProvider = useDeleteIdentityProvider();
    const [revoke, setRevoke] = useState(false);

    return (
        <ConfirmModal
            open
            title={`Delete identity provider ${name}?`}
            okText={revoke ? "Delete and revoke" : "Delete"}
            expected={name}
            ready={!!usage}
            onClose={onClose}
            onConfirm={async () => {
                await deleteProvider.mutateAsync({name, revoke});
                message.success("Identity provider deleted");
            }}
        >
            <Typography.Paragraph>Nobody will be able to get a certificate by signing in with it.</Typography.Paragraph>
            {error && <QueryError error={error}/>}
            {!usage && !error && <Skeleton active/>}
            {usage && <>
                {(usage.blueprints.length > 0 || usage.pending_invitations > 0) && (
                    <ul style={{paddingInlineStart: 20}}>
                        {usage.blueprints.length > 0 && <li>
                            Only invitations will work with {usage.blueprints.length === 1 ? "the blueprint" : "the blueprints"}
                            {" "}<strong>{usage.blueprints.join(", ")}</strong>; the conditions set there are lost.
                        </li>}
                        {usage.pending_invitations > 0 && <li>
                            {count(usage.pending_invitations, "pending invitation")} requiring it will be deleted.
                        </li>}
                    </ul>
                )}
                {usage.valid_certificates > 0 && (
                    <Form.Item extra="Otherwise they work until they expire. Revoking can't be undone.">
                        <Checkbox checked={revoke} onChange={(e) => setRevoke(e.target.checked)}>
                            Also revoke {count(usage.valid_certificates, "valid certificate")} of its users
                        </Checkbox>
                    </Form.Item>
                )}
                {usage.panel_certificates > 0 && (
                    <Typography.Paragraph type="secondary">
                        {count(usage.panel_certificates, "certificate")} of panel users won't be revoked. Remove their access on
                        the page Panel users.
                    </Typography.Paragraph>
                )}
            </>}
        </ConfirmModal>
    );
}

export default function IdentityProviders() {
    const {message} = App.useApp();
    const {data, error, isPending, refetch} = useIdentityProviders();
    const [params, setParams] = useSearchParams();
    const turnedOff = useTurnedOff();
    const test = useTestIdentityProvider();
    const [editing, setEditing] = useState<{ open: boolean; provider: IdentityProvider | null }>({open: false, provider: null});
    const [deleting, setDeleting] = useState<IdentityProvider | null>(null);
    const close = () => setEditing((state) => ({...state, open: false}));

    const startTest = async (name: string) => {
        try {
            window.location.assign(await test.mutateAsync(name));
        } catch (e) {
            message.error((e as Error).message, 10);
        }
    };

    const columns: TableColumnsType<IdentityProvider> = [
        {title: "Name", dataIndex: "name", sorter: (a, b) => a.name.localeCompare(b.name)},
        {title: "Protocol", dataIndex: "kind", render: (kind: ProviderKind) => (
            <Flex gap={6} wrap>{KINDS[kind]}{turnedOff.includes(kind) && <Tag color="warning" style={{margin: 0}}>Turned off</Tag>}</Flex>
        )},
        {title: "Address", key: "address", render: (_, o) => new URL(o.issuer ?? o.authorization_url!).host},
        {title: "Client ID", dataIndex: "client_id", render: (id: string) => <Typography.Text className="mono">{id}</Typography.Text>},
        {
            key: "actions", width: 150, fixed: "right",
            render: (_, o) => (
                <Flex>
                    <Tooltip title="Test signing in">
                        <Button type="text" icon={<ExperimentOutlined/>} aria-label={`Test ${o.name}`}
                                disabled={turnedOff.includes(o.kind)}
                                loading={test.isPending && test.variables === o.name} onClick={() => void startTest(o.name)}/>
                    </Tooltip>
                    <Tooltip title="Edit">
                        <Button type="text" icon={<EditOutlined/>} aria-label={`Edit ${o.name}`}
                                disabled={turnedOff.includes(o.kind)}
                                onClick={() => setEditing({open: true, provider: o})}/>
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
            title="Identity providers"
            description="Services such as GitHub or Keycloak that collaborators sign in with to get a certificate: on their own, if a blueprint allows it, or in addition to an invitation code. They never give access to this panel by themselves."
            actions={
                <Button type="primary" icon={<PlusOutlined/>}
                        disabled={!data || (turnedOff.includes("OIDC") && turnedOff.includes("OAUTH2"))}
                        onClick={() => setEditing({open: true, provider: null})}>
                    Add provider
                </Button>
            }
        >
            <TurnedOffAlerts features={["OIDC", "OAUTH2"]}
                             consequences="Nobody can sign in with them to get a certificate, and they can't be added, changed or tested."/>
            <TurnedOffAlerts features={["SELF_SERVICE"]}
                             consequences="Signing in only counts in addition to an invitation, whatever the blueprints say."/>
            <QueryError error={error} onRetry={() => void refetch()}/>
            <Card styles={{body: {padding: 0}}}>
                <Table size="middle" rowKey="name" columns={columns} dataSource={data?.providers} loading={isPending}
                       scroll={{x: 800}} pagination={false} locale={{emptyText: "No identity providers."}}/>
            </Card>
            <Drawer open={editing.open} size={560} destroyOnHidden onClose={close}
                    title={editing.provider ? `Edit ${editing.provider.name}` : "Add an identity provider"}>
                {data && <ProviderForm provider={editing.provider} redirectUri={data.redirect_uri} onSaved={close}/>}
            </Drawer>
            <Drawer open={params.has("tested")} size={560} title="Test result" destroyOnHidden
                    onClose={() => setParams({}, {replace: true})}>
                <TestResult/>
            </Drawer>
            {deleting && <DeleteProvider name={deleting.name} onClose={() => setDeleting(null)}/>}
        </Page>
    );
}
