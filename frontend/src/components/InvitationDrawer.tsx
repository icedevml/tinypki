import {DeleteOutlined, PlusOutlined} from "@ant-design/icons";
import {Alert, Button, Card, Descriptions, Drawer, Flex, Form, Input, Select, Space, Typography} from "antd";
import {useState} from "react";

import {useBlueprints, useCreateInvitation, useInvitationOptions, useMe} from "../api/queries";
import type {Blueprint, CreatedInvitation, InvitationCreate} from "../api/types";
import {SAN_PLACEHOLDERS, SAN_TYPES, sanProblem, type SanType} from "../lib/san";
import {DurationInput} from "./DurationInput";
import {ROLES, Tags} from "./Tags";
import {TimeText} from "./TimeText";
import {useCodeRequired} from "./TurnedOff";

interface FormValues {
    blueprint: string;
    name?: string;
    common_name?: string;
    sans?: { type: SanType; value: string }[];
    invitation_validity: string;
    not_after: string;
    verify_email?: string;
    verify_phone?: string;
    sign_in_provider?: string;
    sign_in_by?: "anybody" | "username" | "email";
    sign_in_account?: string;
}

const DEFAULT_SANS: FormValues["sans"] = [{type: "dns", value: ""}];

const sanRule = (type: SanType) => ({
    validator: async (_: unknown, value?: string) => {
        const problem = value?.trim() ? sanProblem(type, value.trim()) : null;

        if (problem) {
            throw new Error(problem);
        }
    },
});

function buildRequest(blueprint: Blueprint, values: FormValues): InvitationCreate {
    const account = values.sign_in_account?.trim() || null;
    const common = {
        verify_email: values.verify_email?.trim() || null,
        verify_phone: values.verify_phone?.trim() || null,
        sign_in: values.sign_in_provider ? {
            provider: values.sign_in_provider,
            username: values.sign_in_by === "username" ? account : null,
            email: values.sign_in_by === "email" ? account : null,
        } : null,
        subject_mode: blueprint.subject_mode,
        not_after: values.not_after,
        invitation_validity: values.invitation_validity,
    };

    switch (blueprint.subject_mode) {
        case "SIMPLE_DNS":
            return {...common, req_simple_dns: {name: values.name!.trim()}};
        case "SIMPLE_EMAIL":
            return {...common, req_simple_email: {name: values.name!.trim()}};
        case "DEFAULT":
            return {
                ...common,
                req_default: {
                    subject_common_name: values.common_name!.trim(),
                    subject_alt_names: values.sans!.map(({type, value}) => `${type}:${value.trim()}`),
                },
            };
    }
}

function SubjectFields({blueprint}: { blueprint: Blueprint }) {
    if (blueprint.subject_mode !== "DEFAULT") {
        const type = blueprint.subject_mode === "SIMPLE_DNS" ? "dns" : "email";

        return (
            <Form.Item key={type} name="name" label={type === "dns" ? "DNS name" : "E-mail address"}
                       rules={[{required: true, whitespace: true}, sanRule(type)]}>
                <Input placeholder={SAN_PLACEHOLDERS[type]} autoComplete="off"/>
            </Form.Item>
        );
    }

    return (
        <>
            <Form.Item name="common_name" label="Common name (CN)"
                       extra="Only shown to people and programs. Access depends on the alternative names."
                       rules={[{required: true, whitespace: true}, {max: 64}]}>
                <Input placeholder="example.com" autoComplete="off"/>
            </Form.Item>
            <Form.Item label="Alternative names" required>
                <Form.List name="sans">
                    {(fields, {add, remove}) => (
                        <Flex vertical gap={8}>
                            {fields.map(({key, name}) => (
                                <Flex key={key} gap={8} align="flex-start">
                                    <Form.Item name={[name, "type"]} noStyle>
                                        <Select aria-label="Type" style={{width: 96}}
                                                options={SAN_TYPES.map((type) => ({value: type, label: type}))}/>
                                    </Form.Item>
                                    <Form.Item noStyle dependencies={[["sans", name, "type"]]}>
                                        {({getFieldValue}) => {
                                            const type = (getFieldValue(["sans", name, "type"]) ?? "dns") as SanType;

                                            return (
                                                <Form.Item name={[name, "value"]} dependencies={[["sans", name, "type"]]}
                                                           style={{flex: 1, margin: 0}}
                                                           rules={[
                                                               {required: true, whitespace: true, message: "Enter a value"},
                                                               sanRule(type),
                                                           ]}>
                                                    <Input aria-label="Value" placeholder={SAN_PLACEHOLDERS[type]}
                                                           autoComplete="off"/>
                                                </Form.Item>
                                            );
                                        }}
                                    </Form.Item>
                                    <Button type="text" icon={<DeleteOutlined/>} aria-label="Remove name"
                                            disabled={fields.length === 1} onClick={() => remove(name)}/>
                                </Flex>
                            ))}
                            <Button type="dashed" icon={<PlusOutlined/>} onClick={() => add({type: "dns", value: ""})}>
                                Add name
                            </Button>
                        </Flex>
                    )}
                </Form.List>
            </Form.Item>
        </>
    );
}

/** What the recipient needs besides the code. Nothing is shown when the server has none of it configured. */
function VerificationFields() {
    const {data: options} = useInvitationOptions();
    const codeRequired = useCodeRequired();
    const form = Form.useFormInstance<FormValues>();
    const provider = Form.useWatch("sign_in_provider", form);
    const by = Form.useWatch("sign_in_by", form) ?? "anybody";

    if (options && codeRequired && !options.email && !options.phone) {
        return (
            <Alert type="error" showIcon style={{marginBottom: 24}} title="Invitations can't be created now"
                   description="This installation requires a one-time code for every certificate, but no server for e-mail or SMS is configured."/>
        );
    }

    if (!options || !(options.email || options.phone || options.identity_providers.length
        || options.disabled_identity_providers.length)) {
        return null;
    }

    return (
        <Card size="small" title="Additional verification" style={{marginBottom: 24}}>
            <Typography.Paragraph type="secondary">
                {codeRequired
                    ? "This installation requires a one-time code for every certificate: enter an e-mail address or a phone number to send it to."
                    : "Optional: without it, the code alone is enough to get the certificate."}
            </Typography.Paragraph>
            {options.email && (
                <Form.Item name="verify_email" label="Send a one-time code by e-mail to" rules={[sanRule("email")]}>
                    <Input placeholder={SAN_PLACEHOLDERS.email} autoComplete="off"/>
                </Form.Item>
            )}
            {options.phone && (
                <Form.Item name="verify_phone" label="Send a one-time code by SMS to"
                           rules={[{pattern: /^\s*\+[\d\s().-]+$/, message: "Enter the number with its country code, e.g. +48 123 456 789"}]}>
                    <Input placeholder="+48 123 456 789" autoComplete="off"/>
                </Form.Item>
            )}
            {options.identity_providers.length + options.disabled_identity_providers.length > 0 && (
                <Form.Item name="sign_in_provider" label="Require signing in with">
                    <Select allowClear placeholder="Not required"
                            options={[
                                ...options.identity_providers.map((value) => ({value, label: value})),
                                ...options.disabled_identity_providers.map((value) => (
                                    {value, label: `${value} (turned off in this installation)`, disabled: true})),
                            ]}/>
                </Form.Item>
            )}
            {provider && <>
                <Form.Item name="sign_in_by" label="Whose account" initialValue="anybody">
                    <Select options={[
                        {value: "anybody", label: "Any account"},
                        {value: "username", label: "The one with this username"},
                        {value: "email", label: "The one with this e-mail address"},
                    ]}/>
                </Form.Item>
                {by !== "anybody" && (
                    <Form.Item key={by} name="sign_in_account" label={by === "email" ? "E-mail address" : "Username"}
                               rules={[{required: true, whitespace: true}, ...(by === "email" ? [sanRule("email")] : [])]}>
                        <Input autoComplete="off"/>
                    </Form.Item>
                )}
            </>}
        </Card>
    );
}

function InvitationForm({blueprints, onCreated}: {
    /** The first one is selected. */
    blueprints: Blueprint[];
    onCreated: (invitation: CreatedInvitation) => void;
}) {
    const [form] = Form.useForm<FormValues>();
    const create = useCreateInvitation();
    const selected = Form.useWatch("blueprint", form) ?? blueprints[0].name;
    const blueprint = blueprints.find(({name}) => name === selected) ?? blueprints[0];

    const defaults = (o: Blueprint) => ({
        blueprint: o.name,
        invitation_validity: o.invitation_validity,
        not_after: o.not_after,
    });

    const submit = async (values: FormValues) => {
        try {
            onCreated(await create.mutateAsync({blueprint: blueprint.name, body: buildRequest(blueprint, values)}));
        } catch {
            // shown below the form
        }
    };

    return (
        <Form form={form} layout="vertical" onFinish={submit}
              initialValues={{...defaults(blueprints[0]), sans: DEFAULT_SANS}}>
            <Form.Item name="blueprint" label="Blueprint" rules={[{required: true}]}
                       extra={`${blueprint.key_algorithm}, key generated `
                           + (blueprint.keygen_flow === "CLIENT_SIDE" ? "in the user's browser" : "on the server")}>
                <Select options={blueprints.map(({name, grants_role}) => (
                    {value: name, label: grants_role ? `${name} (panel: ${ROLES[grants_role].label.toLowerCase()})` : name}))}
                        onChange={(name) => form.setFieldsValue(defaults(blueprints.find((o) => o.name === name)!))}/>
            </Form.Item>
            {blueprint.grants_role && (
                <Alert type="warning" showIcon style={{marginBottom: 24}}
                       title={`This invitation is for an ${ROLES[blueprint.grants_role].label.toLowerCase()} of this panel`}
                       description="Its identity is the first DNS name or e-mail address among the alternative names. The issued certificate can sign in to this panel."/>
            )}
            <SubjectFields blueprint={blueprint}/>
            <VerificationFields/>
            <Form.Item name="invitation_validity" label="Invitation validity" rules={[{required: true}]}
                       extra="How long the user can redeem this invitation.">
                <DurationInput/>
            </Form.Item>
            <Form.Item name="not_after" label="Certificate validity" rules={[{required: true}]}
                       extra="Counted from the moment the user redeems the invitation.">
                <DurationInput/>
            </Form.Item>
            <Flex vertical gap={16}>
                {create.error && <Alert type="error" showIcon title={create.error.message}/>}
                <Button type="primary" htmlType="submit" loading={create.isPending} block>Create invitation</Button>
            </Flex>
        </Form>
    );
}

function InvitationResult({invitation}: { invitation: CreatedInvitation }) {
    const url = `${useMe().data?.portal_url ?? window.location.origin}/access`;

    return (
        <Space orientation="vertical" size="large" style={{width: "100%"}}>
            <Alert type="warning" showIcon title="The code is shown only once"
                   description="Send the code and the address to the user. They will use them to obtain their certificate."/>
            {invitation.grants_role && (
                <Alert type="warning" showIcon title="This invitation grants access to the TinyPKI panel"/>
            )}
            <Descriptions column={1} bordered size="small" layout="vertical" items={[
                {
                    key: "code", label: "Code",
                    children: <Typography.Text className="mono" copyable strong style={{fontSize: 18}}>
                        {invitation.redeem_code}
                    </Typography.Text>,
                },
                {key: "url", label: "Address", children: <Typography.Text copyable>{url}</Typography.Text>},
                ...(invitation.subject_common_name
                    ? [{key: "cn", label: "Common name", children: invitation.subject_common_name}] : []),
                {key: "sans", label: "Alternative names", children: <Tags values={invitation.subject_alt_names}/>},
                {key: "expires", label: "Can be redeemed until", children: <TimeText value={invitation.expires_at}/>},
            ]}/>
        </Space>
    );
}

export function InvitationDrawer({open, panel = false, onClose}: {
    open: boolean;
    /** Only blueprints that give access to the panel. */
    panel?: boolean;
    onClose: () => void;
}) {
    const {data: blueprints} = useBlueprints();
    const [created, setCreated] = useState<CreatedInvitation | null>(null);
    const forPanel = blueprints?.filter((o) => o.grants_role) ?? [];
    const others = blueprints?.filter((o) => !o.grants_role) ?? [];
    const choices = panel ? forPanel : [...others, ...forPanel];

    return (
        <Drawer
            open={open}
            title={created ? "Invitation created" : panel ? "Invite a panel user" : "New invitation"}
            size={480}
            destroyOnHidden
            // the code can't be displayed again: don't lose it to a stray click
            mask={{closable: !created}}
            onClose={onClose}
            afterOpenChange={(isOpen) => !isOpen && setCreated(null)}
            footer={created && <Flex justify="end"><Button type="primary" onClick={onClose}>Done</Button></Flex>}
        >
            {created
                ? <InvitationResult invitation={created}/>
                : choices.length > 0 && <InvitationForm blueprints={choices} onCreated={setCreated}/>}
        </Drawer>
    );
}
