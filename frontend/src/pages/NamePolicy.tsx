import {Alert, App, Button, Card, Checkbox, Flex, Form, Select, Skeleton, Tag, Typography} from "antd";
import {useState} from "react";

import {useDeleteNamePolicy, useNamePolicy, useSaveNamePolicy, useStepCA} from "../api/queries";
import type {NamePolicy, NamePolicyResponse} from "../api/types";
import {ConfirmModal} from "../components/ConfirmModal";
import {ManagedOnly} from "../components/ManagedOnly";
import {Page, QueryError} from "../components/Page";
import {emptyPolicy, refusedNames} from "../lib/stepca";

const X509_FIELDS = [
    ["dns", "DNS names", "app.example.com, or *.example.com for exactly one label"],
    ["ips", "IP addresses", "10.0.0.1 or 10.0.0.0/24"],
    ["emails", "E-mail addresses", "alice@example.com, or @example.com for a whole domain"],
    ["uris", "URI hosts", "app.example.com or *.example.com"],
    ["common_names", "Common Names", "Exact values. Common Names matching a rule of another kind are allowed too"],
] as const;

const SSH_HOST_FIELDS = [
    ["dns", "DNS names", "host.example.com or *.example.com"],
    ["ips", "IP addresses", "10.0.0.1 or 10.0.0.0/24"],
    ["principals", "Principals", "Exact names, or * for any"],
] as const;

const SSH_USER_FIELDS = [
    ["emails", "E-mail addresses", "alice@example.com or @example.com"],
    ["principals", "Principals", "Exact user names, or * for any"],
] as const;

function Rules({path, fields}: { path: string[]; fields: readonly (readonly [string, string, string])[] }) {
    return (
        <div style={{display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(280px, 1fr))", columnGap: 24}}>
            {(["allow", "deny"] as const).map((effect) => (
                <div key={effect}>
                    <Typography.Paragraph strong>{effect === "allow" ? "Allow only" : "Deny"}</Typography.Paragraph>
                    {fields.map(([field, label, hint]) => (
                        <Form.Item key={field} name={[...path, effect, field]} label={label} extra={effect === "allow" && hint}>
                            <Select mode="tags" open={false} suffixIcon={null} tokenSeparators={[",", " ", "\n"]}/>
                        </Form.Item>
                    ))}
                </div>
            ))}
        </div>
    );
}

const REASONS = {STEP_ADMIN: "CA administrator", TINYPKI: "TinyPKI", SERVICE: "service"};

function PolicyForm({data}: { data: NamePolicyResponse }) {
    const {message} = App.useApp();
    const {data: stepCA} = useStepCA();
    const save = useSaveNamePolicy();
    const remove = useDeleteNamePolicy();
    const [form] = Form.useForm<NamePolicy>();
    const x509 = Form.useWatch("x509", form);
    const [deleting, setDeleting] = useState(false);

    const refused = x509 ? refusedNames(x509, data.required_names.map((n) => n.name)) : [];
    const missing = data.required_names.filter((n) => refused.includes(n.name));

    const allowMissing = () => {
        const dns = form.getFieldValue(["x509", "allow", "dns"]) as string[];
        form.setFieldValue(["x509", "allow", "dns"], [...new Set([...dns, ...refused])]);
    };

    const submit = async (policy: NamePolicy) => {
        try {
            const saved = await save.mutateAsync(policy);
            form.setFieldsValue(saved.policy ?? emptyPolicy());
            message.success("Name policy saved");
        } catch {
            // shown below the form
        }
    };

    return (
        <Form form={form} layout="vertical" onFinish={submit} initialValues={data.policy ?? emptyPolicy()}>
            <Flex vertical gap={20}>
                <Alert type={data.policy ? "warning" : "info"} showIcon title={data.policy
                    ? "Step CA refuses certificates that break these rules"
                    : "There is no policy: Step CA issues certificates for any name"}
                       description="Once there is any allow rule, every name in a certificate has to match one: with DNS rules only, IP addresses are refused. Deny rules always win. X.509 and SSH rules are independent."/>
                <Card title="X.509 certificates">
                    <Rules path={["x509"]} fields={X509_FIELDS}/>
                    <Form.Item name={["x509", "allow_wildcard_names"]} valuePropName="checked"
                               extra="Applies as soon as there are any X.509 rules.">
                        <Checkbox>Allow certificates for wildcard names, like *.example.com</Checkbox>
                    </Form.Item>
                    {missing.length > 0 && (
                        <Alert type="warning" showIcon title="These names have to stay allowed"
                               action={<Button size="small" onClick={allowMissing}>Allow them</Button>}
                               description={
                                   <Flex vertical gap={8}>
                                       <Flex gap={4} wrap>
                                           {missing.map((n) => (
                                               <Tag key={`${n.reason}/${n.name}`} style={{margin: 0}}>{n.name} ({REASONS[n.reason]})</Tag>
                                           ))}
                                       </Flex>
                                       Step CA refuses a policy that locks out its administrators. Without the others,
                                       certificates of TinyPKI and of published services couldn't be renewed.
                                   </Flex>
                               }/>
                    )}
                </Card>
                <Card title="SSH host certificates"
                      extra={stepCA?.ssh_enabled === false && <Tag>SSH isn't configured in Step CA</Tag>}>
                    <Rules path={["ssh", "host"]} fields={SSH_HOST_FIELDS}/>
                </Card>
                <Card title="SSH user certificates"><Rules path={["ssh", "user"]} fields={SSH_USER_FIELDS}/></Card>
                {save.error && <Alert type="error" showIcon title={save.error.message}/>}
                <Flex gap={8}>
                    <Button type="primary" htmlType="submit" loading={save.isPending}>Save policy</Button>
                    {data.policy && <Button danger onClick={() => setDeleting(true)}>Remove policy</Button>}
                </Flex>
            </Flex>
            <ConfirmModal open={deleting} title="Remove the name policy?" okText="Remove" expected="remove policy"
                          onClose={() => setDeleting(false)}
                          onConfirm={async () => {
                              await remove.mutateAsync();
                              form.setFieldsValue(emptyPolicy());
                              message.success("Name policy removed");
                          }}>
                <Typography.Paragraph>Step CA will issue certificates for any name again.</Typography.Paragraph>
            </ConfirmModal>
        </Form>
    );
}

function Content() {
    const {data, error, refetch} = useNamePolicy();

    return (
        <>
            <QueryError error={error} onRetry={() => void refetch()}/>
            {data ? <PolicyForm data={data}/> : !error && <Card><Skeleton active/></Card>}
        </>
    );
}

export default function NamePolicyPage() {
    return (
        <Page title="Name policy"
              description="Names Step CA may issue certificates for, through any provisioner. Changes take effect immediately and don't affect issued certificates.">
            <ManagedOnly><Content/></ManagedOnly>
        </Page>
    );
}
