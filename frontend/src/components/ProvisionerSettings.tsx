import {Alert, App, Button, Card, Checkbox, Collapse, Flex, Form, Input, Select, Switch, Typography} from "antd";
import {useEffect, useRef, useState} from "react";
import {useNavigate} from "react-router";

import {useStepCA, useUpdateStepProvisioner} from "../api/queries";
import type {ACMESettings, Claims, ProvisionerUpdate, StepProvisionerDetails, Template} from "../api/types";
import {
    ATTESTATION_FORMATS, CHALLENGES, cleanACME, cleanClaims, cleanSimple, cleanTemplate, DEFAULT_DURATIONS, durationProblem,
    NEW_CLAIMS, provisionerUrl, withDefaults,
} from "../lib/stepca";
import {DurationInput} from "./DurationInput";
import {TemplateFields, X509TemplateCard, type X509Values} from "./TemplateFields";

interface Values extends X509Values {
    name: string;
    own_claims: boolean;
    claims: Claims;
    ssh_template?: Partial<Template>;
    acme?: ACMESettings;
}

const toForm = (p: StepProvisionerDetails): Values => ({
    name: p.name,
    own_claims: p.claims !== null,
    claims: p.claims ?? NEW_CLAIMS,
    x509_mode: p.x509_simple ? "simple" : "advanced",
    x509_simple: p.x509_simple ?? undefined,
    x509_template: p.x509_template ?? {template: p.x509_base_template, data: ""},
    ssh_template: p.ssh_template ?? {template: p.ssh_base_template, data: ""},
    acme: p.acme ? withDefaults(p.acme) : undefined,
});

/** The settings as they are now, for requests that change something else. */
export const currentSettings = (
    {name, claims, x509_template, ssh_template, acme, revision}: StepProvisionerDetails,
): ProvisionerUpdate => ({name, claims, x509_template, ssh_template, acme, revision});

const DURATIONS = [["min", "Shortest", "m"], ["default", "Default", "h"], ["max", "Longest", "d"]] as const;

const DurationFields = ({name}: { name: keyof typeof DEFAULT_DURATIONS }) => (
    <div className="form-row">
        {DURATIONS.map(([field, label, unit]) => (
            <Form.Item key={field} name={["claims", name, field]} label={label}
                       dependencies={DURATIONS.filter(([other]) => other !== field).map(([other]) => ["claims", name, other])}
                       rules={[({getFieldValue}) => ({
                           validator: async () => {
                               const problem = durationProblem(name, field, getFieldValue(["claims", name]));

                               if (problem) {
                                   throw new Error(problem);
                               }
                           },
                       })]}>
                <DurationInput placeholder="CA's default" defaultUnit={unit}/>
            </Form.Item>
        ))}
    </div>
);

function ACMEFields({directory}: { directory: string | null }) {
    const form = Form.useFormInstance<Values>();
    const challenges = Form.useWatch(["acme", "challenges"], form);
    const requireEab = Form.useWatch(["acme", "require_eab"], form);

    return (
        <Card title="ACME">
            <div className="form-narrow">
                <Form.Item label="Directory" extra={directory
                    ? "The address for ACME clients. They have to trust the CA's root certificate."
                    : "To let your servers obtain certificates, create another ACME provisioner."}>
                    {directory
                        ? <Typography.Text className="mono" copyable style={{wordBreak: "break-all"}}>{directory}</Typography.Text>
                        : "Not published: this provisioner is only for this panel's own certificate."}
                </Form.Item>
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

/** The form, which starts anew when the provisioner is changed by someone else, unless there's anything to lose. */
export function ProvisionerSettings({provisioner}: { provisioner: StepProvisionerDetails }) {
    const [edited, setEdited] = useState(provisioner);
    const dirty = useRef(false);
    const latest = useRef(provisioner);
    latest.current = provisioner;

    const load = (p: StepProvisionerDetails) => {
        dirty.current = false;
        setEdited(p);
    };

    useEffect(() => {
        if (!dirty.current) {
            setEdited(latest.current);
        }
    }, [provisioner.revision]);

    return (
        <SettingsForm key={edited.revision} provisioner={edited} onEdit={() => {
            dirty.current = true;
        }} onSaved={load} outdated={provisioner.revision !== edited.revision} onReload={() => load(provisioner)}/>
    );
}

function SettingsForm({provisioner, outdated, onEdit, onSaved, onReload}: {
    provisioner: StepProvisionerDetails; outdated: boolean; onEdit: () => void;
    onSaved: (saved: StepProvisionerDetails) => void; onReload: () => void;
}) {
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
                    x509_simple: values.x509_mode === "simple" ? cleanSimple(values.x509_simple) : null,
                    x509_template: values.x509_mode === "simple" ? null : cleanTemplate(values.x509_template),
                    revision: provisioner.revision,
                    ssh_template: isJwk ? cleanTemplate(values.ssh_template) : null,
                    acme: values.acme ? cleanACME(values.acme) : null,
                },
            });
            message.success("Settings saved");
            onSaved(saved);

            if (saved.name !== provisioner.name) {
                void navigate(provisionerUrl(saved.name), {replace: true});
            }
        } catch {
            // shown below the form
        }
    };

    return (
        // fields that aren't displayed keep their values
        <Form form={form} layout="vertical" initialValues={toForm(provisioner)} onValuesChange={onEdit}
              onFinish={() => submit(form.getFieldsValue(true))}>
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
                                <Typography.Paragraph type="secondary" style={{marginTop: -16}}>
                                    Empty fields are inherited from Step CA: 5 minutes, 24 hours and 24 hours, unless its
                                    configuration file says otherwise.
                                </Typography.Paragraph>
                                <Form.Item>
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
                {!isJwk && <ACMEFields directory={provisioner.acme_directory}/>}
                <X509TemplateCard provisioner={provisioner} onEdit={onEdit}/>
                {isJwk && (
                    <Collapse items={[{
                        key: "ssh", label: "SSH certificate template", forceRender: true,
                        children: <TemplateFields name="ssh_template"/>,
                    }]} defaultActiveKey={provisioner.ssh_template ? ["ssh"] : []}/>
                )}
                {outdated && !update.isPending && (
                    <Alert type="warning" showIcon title="The provisioner has been changed outside this form"
                           description="Your changes can't be saved over it. Load the current settings and make them again."
                           action={<Button size="small" onClick={onReload}>Load current settings</Button>}/>
                )}
                {update.error && <Alert type="error" showIcon title={update.error.message}/>}
                <div>
                    <Button type="primary" htmlType="submit" loading={update.isPending}>Save settings</Button>
                </div>
            </Flex>
        </Form>
    );
}
