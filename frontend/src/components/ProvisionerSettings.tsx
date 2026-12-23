import {Alert, App, Button, Card, Checkbox, Collapse, Flex, Form, Input, Select, Switch} from "antd";
import {useNavigate} from "react-router";

import {useStepCA, useUpdateStepProvisioner} from "../api/queries";
import type {ACMESettings, Claims, ProvisionerSettings as Settings, StepProvisionerDetails, Template} from "../api/types";
import {
    ATTESTATION_FORMATS, CHALLENGES, cleanACME, cleanClaims, cleanTemplate, NEW_CLAIMS, provisionerUrl, withDefaults,
} from "../lib/stepca";

interface Values {
    name: string;
    own_claims: boolean;
    claims: Claims;
    x509_template?: Partial<Template>;
    ssh_template?: Partial<Template>;
    acme?: ACMESettings;
}

const toForm = (p: StepProvisionerDetails): Values => ({
    name: p.name,
    own_claims: p.claims !== null,
    claims: p.claims ?? NEW_CLAIMS,
    x509_template: p.x509_template ?? {template: "", data: ""},
    ssh_template: p.ssh_template ?? {template: "", data: ""},
    acme: p.acme ? withDefaults(p.acme) : undefined,
});

/** The settings as they are now, for requests that change something else. */
export const currentSettings = ({name, claims, x509_template, ssh_template, acme}: StepProvisionerDetails): Settings =>
    ({name, claims, x509_template, ssh_template, acme});

const DurationFields = ({name}: { name: "x509" | "ssh_user" | "ssh_host" }) => (
    <div className="form-row">
        {([["min", "Shortest"], ["default", "Default"], ["max", "Longest"]] as const).map(([field, label]) => (
            <Form.Item key={field} name={["claims", name, field]} label={label}>
                <Input placeholder="CA's default" autoComplete="off"/>
            </Form.Item>
        ))}
    </div>
);

const TemplateFields = ({name, label}: { name: "x509_template" | "ssh_template"; label: string }) => (
    <>
        <Form.Item name={[name, "template"]} label={label} extra="Go template that produces JSON. Empty: Step CA's default template.">
            <Input.TextArea className="mono" autoSize={{minRows: 5, maxRows: 24}} spellCheck={false}/>
        </Form.Item>
        <Form.Item name={[name, "data"]} label="Template data" extra="JSON object with values the template can use. Optional.">
            <Input.TextArea className="mono" autoSize={{minRows: 2, maxRows: 12}} spellCheck={false}
                            placeholder={'{"organization": "Example"}'}/>
        </Form.Item>
    </>
);

function ACMEFields() {
    const form = Form.useFormInstance<Values>();
    const challenges = Form.useWatch(["acme", "challenges"], form);
    const requireEab = Form.useWatch(["acme", "require_eab"], form);

    return (
        <Card title="ACME">
            <div className="form-narrow">
                <Form.Item name={["acme", "challenges"]} label="Challenges"
                           rules={[{required: true, message: "Select at least one challenge."}]}>
                    <Checkbox.Group options={CHALLENGES}/>
                </Form.Item>
                {/* kept while hidden, because they are sent back */}
                <div hidden={!challenges?.includes("DEVICE_ATTEST_01")}>
                    <Form.Item name={["acme", "attestation_formats"]} label="Attestation formats"
                               rules={[{required: true, message: "Select at least one format."}]}>
                        <Checkbox.Group options={ATTESTATION_FORMATS}/>
                    </Form.Item>
                    <Form.Item name={["acme", "attestation_roots"]} label="Attestation root certificates"
                               extra="PEM. Trusted instead of the vendors' roots built into Step CA; TPM attestation needs them. Optional.">
                        <Input.TextArea className="mono" autoSize={{minRows: 3, maxRows: 12}} spellCheck={false}/>
                    </Form.Item>
                </div>
                <Form.Item name={["acme", "force_cn"]} valuePropName="checked"
                           extra="Many clients request certificates without a Common Name.">
                    <Checkbox>Use the first name as the Common Name when there is none</Checkbox>
                </Form.Item>
                <Form.Item name={["acme", "require_eab"]} valuePropName="checked" style={{marginBottom: requireEab ? 12 : 24}}>
                    <Checkbox>Require External Account Binding</Checkbox>
                </Form.Item>
                {requireEab && (
                    <Alert type="warning" showIcon style={{marginBottom: 24}} title="No new ACME accounts will be possible"
                           description="Open source Step CA enforces External Account Binding, but can't create the keys for it. Only existing accounts will work."/>
                )}
                <div className="form-row">
                    <Form.Item name={["acme", "terms_of_service"]} label="Terms of service">
                        <Input placeholder="https://" autoComplete="off"/>
                    </Form.Item>
                    <Form.Item name={["acme", "website"]} label="Website">
                        <Input placeholder="https://" autoComplete="off"/>
                    </Form.Item>
                </div>
                <Form.Item name={["acme", "caa_identities"]} label="CAA identities"
                           extra="Host names that identify this CA in CAA records of DNS. Announced to clients only; Step CA doesn't check CAA.">
                    <Select mode="tags" open={false} suffixIcon={null} tokenSeparators={[",", " "]}/>
                </Form.Item>
            </div>
        </Card>
    );
}

export function ProvisionerSettings({provisioner}: { provisioner: StepProvisionerDetails }) {
    const {message} = App.useApp();
    const navigate = useNavigate();
    const {data: stepCA} = useStepCA();
    const update = useUpdateStepProvisioner();
    const [form] = Form.useForm<Values>();
    const ownClaims = Form.useWatch("own_claims", form);
    const sshEnabled = Form.useWatch(["claims", "ssh_enabled"], form);
    const isJwk = provisioner.type === "JWK";
    const fixedName = provisioner.registered || provisioner.step_admins.length > 0;

    const submit = async (values: Values) => {
        try {
            const saved = await update.mutateAsync({
                name: provisioner.name,
                body: {
                    name: values.name.trim(),
                    claims: values.own_claims ? cleanClaims(values.claims) : null,
                    x509_template: cleanTemplate(values.x509_template),
                    ssh_template: isJwk ? cleanTemplate(values.ssh_template) : null,
                    acme: values.acme ? cleanACME(values.acme) : null,
                },
            });
            message.success("Settings saved");
            form.setFieldsValue(toForm(saved));

            if (saved.name !== provisioner.name) {
                void navigate(provisionerUrl(saved.name), {replace: true});
            }
        } catch {
            // shown below the form
        }
    };

    return (
        // fields that aren't displayed keep their values
        <Form form={form} layout="vertical" initialValues={toForm(provisioner)} onFinish={() => submit(form.getFieldsValue(true))}>
            <Flex vertical gap={20}>
                <Card title="General">
                    <div className="form-narrow">
                        <Form.Item name="name" label="Name" rules={[{required: true, whitespace: true}]}
                                   extra={fixedName
                                       ? "Can't be changed while TinyPKI or a CA administrator uses the provisioner."
                                       : !isJwk && "Renaming changes the address of the ACME directory; clients have to be reconfigured."}>
                            <Input disabled={fixedName} autoComplete="off"/>
                        </Form.Item>
                        <Form.Item name="own_claims" label="Override the CA's defaults for certificates" valuePropName="checked"
                                   extra="Otherwise validity and renewal follow Step CA's own configuration file.">
                            <Switch/>
                        </Form.Item>
                        {ownClaims && (
                            <>
                                <DurationFields name="x509"/>
                                <Form.Item extra="Validity as hours, minutes and seconds, e.g. 24h or 2160h (90 days) or 5m.">
                                    <Flex vertical gap={8}>
                                        <Form.Item name={["claims", "disable_renewal"]} valuePropName="checked" noStyle>
                                            <Checkbox>Don't allow renewal</Checkbox>
                                        </Form.Item>
                                        <Form.Item name={["claims", "allow_renewal_after_expiry"]} valuePropName="checked" noStyle>
                                            <Checkbox>Allow renewal of expired certificates</Checkbox>
                                        </Form.Item>
                                        <Form.Item name={["claims", "disable_smallstep_extensions"]} valuePropName="checked" noStyle>
                                            <Checkbox>Leave out the extension that names the provisioner</Checkbox>
                                        </Form.Item>
                                    </Flex>
                                </Form.Item>
                                {isJwk && (
                                    <>
                                        <Form.Item name={["claims", "ssh_enabled"]} valuePropName="checked"
                                                   extra={stepCA?.ssh_enabled === false && "This Step CA has no SSH CA keys, so it has no effect."}>
                                            <Checkbox>Allow SSH certificates</Checkbox>
                                        </Form.Item>
                                        {sshEnabled && (
                                            <>
                                                <strong>SSH user certificates</strong>
                                                <DurationFields name="ssh_user"/>
                                                <strong>SSH host certificates</strong>
                                                <DurationFields name="ssh_host"/>
                                            </>
                                        )}
                                    </>
                                )}
                            </>
                        )}
                    </div>
                </Card>
                {!isJwk && <ACMEFields/>}
                <Collapse items={[
                    {
                        key: "x509", label: "X.509 certificate template", forceRender: true,
                        children: <TemplateFields name="x509_template" label="Template"/>,
                    },
                    ...(isJwk ? [{
                        key: "ssh", label: "SSH certificate template", forceRender: true,
                        children: <TemplateFields name="ssh_template" label="Template"/>,
                    }] : []),
                ]} defaultActiveKey={provisioner.x509_template ? ["x509"] : []}/>
                {update.error && <Alert type="error" showIcon title={update.error.message}/>}
                <div>
                    <Button type="primary" htmlType="submit" loading={update.isPending}>Save settings</Button>
                </div>
            </Flex>
        </Form>
    );
}
