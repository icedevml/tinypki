import {Alert, Button, Card, Checkbox, Form, Input, Segmented, Tooltip, Typography} from "antd";

import {useCRL} from "../api/queries";
import type {ACMESettings, SimpleX509Template, StepProvisionerDetails, Template} from "../api/types";
import {cleanSimple, crlMismatch, renderTemplate, USAGES} from "../lib/stepca";

export interface X509Values {
    x509_mode: "simple" | "advanced";
    x509_simple?: Partial<SimpleX509Template>;
    x509_template?: Partial<Template>;
    acme?: ACMESettings;
}

const NAME_RULES = [
    {max: 64}, {pattern: /^(?!.*\{\{)/, message: "Can't contain {{."},
];

export const TemplateFields = ({name}: { name: "x509_template" | "ssh_template" }) => (
    <>
        <Form.Item name={[name, "template"]} label="Template"
                   extra="Go template that produces JSON. Leave it empty to return to Step CA's default template.">
            <Input.TextArea className="mono" autoSize={{minRows: 5, maxRows: 24}} spellCheck={false}/>
        </Form.Item>
        <Form.Item name={[name, "data"]} label="Template data" extra="JSON object with values the template can use. Optional.">
            <Input.TextArea className="mono" autoSize={{minRows: 2, maxRows: 12}} spellCheck={false}
                            placeholder={'{"organization": "Example"}'}/>
        </Form.Item>
    </>
);

/** A few simple settings, or the raw template. A template written by hand can't be shown as simple settings any more. */
export function X509TemplateCard({provisioner, onEdit}: { provisioner: StepProvisionerDetails; onEdit: () => void }) {
    const form = Form.useFormInstance<X509Values>();
    const {data: crl} = useCRL();
    const mode = Form.useWatch("x509_mode", form) ?? (provisioner.x509_simple ? "simple" : "advanced");
    const simple = cleanSimple(Form.useWatch("x509_simple", {form, preserve: true}));
    const crlUrl = simple.crl_url;
    const template = Form.useWatch(["x509_template", "template"], form) ?? "";
    const templateData = Form.useWatch(["x509_template", "data"], form);
    const challenges = Form.useWatch(["acme", "challenges"], form);

    const generated = renderTemplate(provisioner.x509_base_template, simple);
    const custom = !provisioner.x509_simple || (mode === "advanced" && (template !== generated || !!templateData?.trim()));
    // a missing one can still be added
    const locked = provisioner.required_usages.filter((u) => simple.usages.includes(u));
    const ownUrl = crl?.available ? crl.idp_urls[0] ?? crl.url : null;
    const mismatch = crlMismatch(mode === "simple" ? crlUrl ?? "" : template, crl)
        && (mode === "simple" ? !!crlUrl : template.includes("crlDistributionPoints"));

    const switchTo = (next: X509Values["x509_mode"]) => {
        if (next === "advanced") {
            form.setFieldValue(["x509_template", "template"], generated);
        }

        form.setFieldValue("x509_mode", next);
    };

    return (
        <Card title="X.509 certificate template" extra={
            <Tooltip title={custom && "The template was edited by hand, so it can't be shown as simple settings"}>
                <Segmented value={mode} onChange={switchTo} options={[
                    {value: "simple", label: "Simple", disabled: custom}, {value: "advanced", label: "Advanced"},
                ]}/>
            </Tooltip>
        }>
            <Form.Item name="x509_mode" hidden><Input/></Form.Item>
            <div hidden={mode !== "simple"} className="form-narrow">
                <Form.Item name={["x509_simple", "usages"]} label="Certificates are for"
                           rules={[{required: mode === "simple", message: "Select at least one."}]}
                           extra={locked.length > 0 && "What TinyPKI or a CA administrator needs can't be turned off."}>
                    <Checkbox.Group options={USAGES.map((u) => ({...u, disabled: locked.includes(u.value)}))}/>
                </Form.Item>
                <div className="form-row">
                    <Form.Item name={["x509_simple", "organization"]} label="Organization (O)" rules={NAME_RULES}>
                        <Input autoComplete="off"/>
                    </Form.Item>
                    <Form.Item name={["x509_simple", "organizational_unit"]} label="Organizational unit (OU)" rules={NAME_RULES}>
                        <Input autoComplete="off"/>
                    </Form.Item>
                    <Form.Item name={["x509_simple", "country"]} label="Country (C)"
                               rules={[{pattern: /^\s*[A-Za-z]{2}\s*$/, message: "Two letters, e.g. PL."}]}>
                        <Input autoComplete="off"/>
                    </Form.Item>
                </div>
                <Typography.Paragraph type="secondary" style={{marginTop: -20, marginBottom: 24}}>
                    Put into the subject of every certificate. If any is set, only the Common Name is taken from the request. Optional.
                </Typography.Paragraph>
                <Form.Item name={["x509_simple", "crl_url"]} label="CRL address"
                           rules={[{pattern: /^\s*https?:\/\/\S+\s*$/, message: "Has to be a http:// or https:// address."}]}
                           extra="Put into new certificates, so that clients can check whether they were revoked. Renewed certificates keep what they had. Optional.">
                    <Input placeholder="http://" autoComplete="off"/>
                </Form.Item>
                {ownUrl && crlUrl !== ownUrl && (
                    <Button size="small" onClick={() => {
                        form.setFieldValue(["x509_simple", "crl_url"], ownUrl);
                        onEdit();
                    }}>
                        Use this CA's CRL: {ownUrl}
                    </Button>
                )}
                {generated !== provisioner.x509_base_template && simple.usages.includes("server")
                    && challenges?.includes("DEVICE_ATTEST_01") && (
                    <Alert type="info" showIcon style={{marginTop: 16}}
                           title="Certificates issued after device attestation will be valid for servers too"
                           description="Step CA's default for them is client authentication only. To keep that, select only Client."/>
                )}
            </div>
            <div hidden={mode !== "advanced"}><TemplateFields name="x509_template"/></div>
            {mismatch && (
                <Alert type="warning" showIcon style={{marginTop: 16}} title="Clients will refuse this CA's CRL"
                       description={`The CRL says that it's published at ${crl?.idp_urls.join(", ")}, and certificates have to contain the same address.`}/>
            )}
            {crl && !crl.available && crlUrl && mode === "simple" && (
                <Alert type="warning" showIcon style={{marginTop: 16}} title="Step CA doesn't serve a CRL"
                       description="Enable it in Step CA's configuration file, unless the address belongs to another service."/>
            )}
        </Card>
    );
}
