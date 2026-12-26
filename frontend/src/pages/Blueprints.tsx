import {DeleteOutlined, EditOutlined, PlusOutlined} from "@ant-design/icons";
import {
    Alert, App, Button, Card, Checkbox, Drawer, Flex, Form, Input, InputNumber, Radio, Select, Space, Table,
    type TableColumnsType, Tag, Tooltip, Typography,
} from "antd";
import {useState} from "react";
import {Link} from "react-router";

import {
    useBlueprints, useDeleteBlueprint, useIdentityProviders, useKeyAlgorithms, useProvisioners, useSaveBlueprint,
} from "../api/queries";
import type {Blueprint, PanelRole, SubjectMode} from "../api/types";
import {ConfirmModal} from "../components/ConfirmModal";
import {DurationInput} from "../components/DurationInput";
import {Page, QueryError} from "../components/Page";
import {ROLES, RoleTag} from "../components/Tags";
import {TurnedOffAlerts, useCodeRequired, useTurnedOff} from "../components/TurnedOff";
import {formatDuration} from "../lib/duration";
import {
    conditionAttributes, EMAIL_DOMAIN, fromSelfServiceForm, NEW_SELF_SERVICE, type SelfServiceForm, toSelfServiceForm,
} from "../lib/identityProviders";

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
    grants_role: null,
    available_to_operators: false,
    self_service: null,
} as const;

/** What the form has instead of the blueprint's fields of the same names. */
type FormValues = Omit<Blueprint, "grants_role" | "self_service"> & {
    grants_role: PanelRole | "NONE";
    self_service_on: boolean;
    self_service?: SelfServiceForm;
};

/** Certificates without an invitation. */
function SelfServiceFields() {
    const {data} = useIdentityProviders();
    const form = Form.useFormInstance<FormValues>();
    const settings = Form.useWatch("self_service", form);
    const provider = data?.providers.find(({name}) => name === settings?.provider);
    const turnedOff = useTurnedOff();
    const codeRequired = useCodeRequired();

    const attributes = conditionAttributes(provider?.mapping ?? {}).flatMap((name) => name === "email"
        ? [{value: "email", label: "email"}, {value: EMAIL_DOMAIN, label: "email domain"}]
        : [{value: name, label: name}]);

    return (
        <Card size="small" style={{marginBottom: 24}}>
            <Flex vertical gap={8} style={{marginBottom: turnedOff.length || codeRequired ? 16 : 0}}>
                <TurnedOffAlerts features={["SELF_SERVICE"]}
                                 consequences="These settings have no effect: only invitations work with this blueprint."/>
                <TurnedOffAlerts features={["OIDC", "OAUTH2"]}
                                 consequences="Nobody can sign in with them, so they give no certificates."/>
                {codeRequired && (
                    <Alert type="info" showIcon title="A one-time code is always required in this installation"
                           description="It's sent to the e-mail address of the account. Accounts without one get no certificate."/>
                )}
            </Flex>
            <Form.Item name={["self_service", "provider"]} label="Identity provider"
                       rules={[{required: true, message: "Choose an identity provider"}]}
                       extra={data?.providers.length === 0
                           && <>Add one on the page <Link to="/identity-providers">Identity providers</Link> first.</>}>
                <Select options={data?.providers.map(({name, kind}) => ({
                    value: name, label: turnedOff.includes(kind) ? `${name} (turned off)` : name, disabled: turnedOff.includes(kind),
                }))}/>
            </Form.Item>
            <Form.Item label="Conditions" extra="All of them have to be met. Any of the values is enough for a condition.">
                <Form.List name={["self_service", "conditions"]}>
                    {(fields, {add, remove}) => (
                        <Flex vertical gap={8}>
                            {!fields.length && (
                                <Alert type="warning" showIcon
                                       title={`Everybody who can sign in with ${provider?.name ?? "the provider"} gets a certificate`}
                                       description="With public services such as GitHub or Google, that's the whole world."/>
                            )}
                            {fields.map(({key, name}) => (
                                <Flex key={key} gap={8} align="flex-start">
                                    <Form.Item name={[name, "attribute"]} style={{width: 140, margin: 0}}
                                               rules={[{required: true, message: "Choose an attribute"}]}>
                                        <Select aria-label="Attribute" options={attributes}/>
                                    </Form.Item>
                                    <Form.Item name={[name, "values"]} style={{flex: 1, margin: 0}}
                                               rules={[{required: true, message: "Enter a value"}]}>
                                        <Select mode="tags" open={false} suffixIcon={null} aria-label="Values"
                                                placeholder="is one of… (Enter adds a value)"/>
                                    </Form.Item>
                                    <Button type="text" icon={<DeleteOutlined/>} aria-label="Remove condition"
                                            onClick={() => remove(name)}/>
                                </Flex>
                            ))}
                            <Button type="dashed" icon={<PlusOutlined/>} onClick={() => add({values: []})}>Add condition</Button>
                        </Flex>
                    )}
                </Form.List>
            </Form.Item>
            <Form.Item name={["self_service", "common_name"]} label="Common name (CN)"
                       dependencies={[["self_service", "subject_alt_names"]]}
                       extra="From the account: {username}, {email}, {name} or {id}. A name that somebody else's valid certificate has is refused."
                       rules={[({getFieldValue}) => ({
                           validator: async (_, value?: string) => {
                               if (!value?.trim() && !getFieldValue(["self_service", "subject_alt_names"])?.length) {
                                   throw new Error("Enter a common name or an alternative name");
                               }
                           },
                       })]}>
                <Input placeholder="{username}" autoComplete="off"/>
            </Form.Item>
            <Form.Item name={["self_service", "subject_alt_names"]} label="Alternative names"
                       extra="An e-mail address that the provider doesn't vouch for is confirmed with a code.">
                <Select mode="tags" options={["email:{email}", "dns:{username}.example.com"].map((value) => ({value}))}/>
            </Form.Item>
            <Form.Item name={["self_service", "max_certificates"]} label="Valid certificates per account"
                       rules={[{required: true}]} style={{margin: 0}}>
                <InputNumber min={1} max={100} precision={0}/>
            </Form.Item>
        </Card>
    );
}

function BlueprintForm({blueprint, onSaved}: { blueprint: Blueprint | null; onSaved: () => void }) {
    const {message} = App.useApp();
    const {data: provisioners} = useProvisioners();
    const {data: algorithms} = useKeyAlgorithms();
    const save = useSaveBlueprint();

    if (!provisioners || !algorithms) {
        return null;
    }

    const submit = async ({name, self_service_on, self_service, grants_role, ...rest}: FormValues) => {
        const role = grants_role === "NONE" ? null : grants_role;
        const settings = {
            ...rest,
            grants_role: role,
            // the fields aren't there for blueprints that give access to the panel
            available_to_operators: !role && !!rest.available_to_operators,
            self_service: !role && self_service_on && self_service ? fromSelfServiceForm(self_service) : null,
        };

        try {
            await save.mutateAsync({name: blueprint?.name ?? name.trim(), isNew: !blueprint, settings});
            message.success(blueprint ? "Blueprint updated" : "Blueprint created");
            onSaved();
        } catch {
            // shown below the form
        }
    };

    const initial = blueprint ?? {
        ...NEW_BLUEPRINT,
        provisioner_name: (provisioners.find((o) => o.is_default) ?? provisioners[0])?.name,
        key_algorithm: algorithms[0],
    };

    return (
        <Form<FormValues> layout="vertical" onFinish={submit} initialValues={{
            ...initial,
            grants_role: initial.grants_role ?? "NONE",
            self_service_on: !!initial.self_service,
            self_service: toSelfServiceForm(initial.self_service ?? NEW_SELF_SERVICE),
        }}>
            <Form.Item name="name" label="Name" rules={[{required: true, whitespace: true}]}>
                <Input disabled={!!blueprint} autoComplete="off"/>
            </Form.Item>
            <Form.Item name="provisioner_name" label="Provisioner" rules={[{required: true}]}>
                <Select options={provisioners.map(({name}) => ({value: name, label: name}))}/>
            </Form.Item>
            <Form.Item name="grants_role" label="Access to this panel" dependencies={["provisioner_name"]}
                       extra="Whoever is invited with this blueprint becomes a panel user: the common name, or else the first DNS or e-mail name, is their identity. Applies to new invitations."
                       rules={[({getFieldValue}) => ({
                           validator: async (_, role: string) => {
                               const provisioner = provisioners.find((o) => o.name === getFieldValue("provisioner_name"));

                               if (role !== "NONE" && provisioner && !provisioner.allows_sign_in) {
                                   throw new Error("Certificates of this provisioner can't sign in to TinyPKI. Choose another one, or allow it on the provisioner's page.");
                               }
                           },
                       })]}>
                <Select options={[
                    {value: "NONE", label: "None"},
                    ...Object.entries(ROLES).map(([value, {label}]) => ({value, label})),
                ]}/>
            </Form.Item>
            <Form.Item noStyle dependencies={["grants_role", "self_service_on"]}>
                {({getFieldValue}) => getFieldValue("grants_role") === "NONE" && <>
                    <Form.Item name="available_to_operators" valuePropName="checked"
                               extra="Without it, only administrators can.">
                        <Checkbox>Operators can invite collaborators with it</Checkbox>
                    </Form.Item>
                    <Form.Item name="self_service_on" valuePropName="checked"
                               extra="Collaborators sign in with an identity provider and get a certificate on their own. Invitations still work.">
                        <Checkbox>Available without an invitation</Checkbox>
                    </Form.Item>
                    {getFieldValue("self_service_on") && <SelfServiceFields/>}
                </>}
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
            render: (name: string, o) => (
                <Flex gap={6} wrap align="center">
                    {name}<RoleTag role={o.grants_role}/>
                    {o.available_to_operators && (
                        <Tooltip title="Operators can invite collaborators with it"><Tag style={{margin: 0}}>Operators</Tag></Tooltip>
                    )}
                    {o.self_service && (
                        <Tooltip title="Available without an invitation, after signing in with this provider">
                            <Tag color="purple" style={{margin: 0}}>{o.self_service.provider}</Tag>
                        </Tooltip>
                    )}
                </Flex>
            ),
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
            <Drawer open={editing.open} size={560} destroyOnHidden onClose={close}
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
