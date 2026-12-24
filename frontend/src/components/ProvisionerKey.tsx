import {Alert, App, Button, Card, Descriptions, Drawer, Flex, Form, Radio, Tag, Tooltip, Typography} from "antd";
import {useState} from "react";

import {useUpdateStepProvisioner} from "../api/queries";
import type {ProvisionerKey as Key, ProvisionerKeyAlgorithm, StepProvisionerDetails} from "../api/types";
import {DEFAULT_KEY_ALGORITHM, KeyFields, keyFromForm} from "./ProvisionerForms";
import {currentSettings} from "./ProvisionerSettings";

interface Values {
    mode: "generate" | "import" | "unpublish";
    algorithm: ProvisionerKeyAlgorithm;
    password?: string;
    public_key?: string;
    encrypted_key?: string;
}

function KeyForm({provisioner, onSaved}: { provisioner: StepProvisionerDetails; onSaved: () => void }) {
    const {message} = App.useApp();
    const update = useUpdateStepProvisioner();
    const [form] = Form.useForm<Values>();
    const mode = Form.useWatch("mode", form) ?? "generate";
    const {registered, step_admins} = provisioner;
    const needsPublishedKey = step_admins.length > 0;

    const submit = async (values: Values) => {
        const key: Key = values.mode === "unpublish" ? {mode: "unpublish"} : keyFromForm({...values, mode: values.mode});

        try {
            await update.mutateAsync({name: provisioner.name, body: {...currentSettings(provisioner), key}});
            message.success("Key changed");
            onSaved();
        } catch {
            // shown below the form
        }
    };

    return (
        <Form form={form} layout="vertical" onFinish={submit} initialValues={{mode: "generate", algorithm: DEFAULT_KEY_ALGORITHM}}>
            <Form.Item name="mode">
                <Radio.Group vertical options={[
                    {value: "generate", label: "Generate a new key"},
                    // TinyPKI has to hold the private key of a provisioner it uses
                    {value: "import", label: "Use an existing key", disabled: registered},
                    {
                        value: "unpublish", label: "Keep the key, but stop publishing it",
                        disabled: !provisioner.jwk?.has_encrypted_key || (needsPublishedKey && !registered),
                    },
                ]}/>
            </Form.Item>
            <Alert type="warning" showIcon style={{marginBottom: 24}} title={mode === "unpublish"
                ? "The provisioner won't work in Step CLI any more, unless the key is given in a file. Keep a copy of the key if you may need it; TinyPKI doesn't show it."
                : "The current key stops working immediately, for everyone who uses the provisioner in Step CLI or in scripts. Issued certificates stay valid."}/>
            {mode !== "unpublish" && (
                <KeyFields mode={mode} password={!registered || needsPublishedKey ? "required" : "optional"}/>
            )}
            {mode === "generate" && registered && (
                <Alert type="info" style={{marginBottom: 24}} title="TinyPKI's copy of the key is replaced too."/>
            )}
            <Flex vertical gap={16}>
                {update.error && <Alert type="error" showIcon title={update.error.message}/>}
                <Button type="primary" danger htmlType="submit" loading={update.isPending} block>
                    {mode === "unpublish" ? "Stop publishing" : "Change key"}
                </Button>
            </Flex>
        </Form>
    );
}

export function ProvisionerKey({provisioner}: { provisioner: StepProvisionerDetails }) {
    const [open, setOpen] = useState(false);
    const jwk = provisioner.jwk!;

    return (
        <Card title="Key" extra={
            <Tooltip title={provisioner.key_locked && (provisioner.is_own
                ? "TinyPKI manages Step CA with this key"
                : "A super administrator of Step CA signs in with this provisioner. Change its key with Step CLI.")}>
                <Button size="small" disabled={provisioner.key_locked} onClick={() => setOpen(true)}>Change key</Button>
            </Tooltip>
        }>
            <Descriptions column={1} bordered size="small" styles={{label: {width: 220}, content: {wordBreak: "break-word"}}} items={[
                {key: "alg", label: "Algorithm", children: jwk.algorithm},
                {
                    key: "kid", label: "Key ID",
                    children: <Typography.Text className="mono" copyable={!!jwk.key_id}>{jwk.key_id ?? "—"}</Typography.Text>,
                },
                {
                    key: "published", label: "Encrypted private key",
                    children: jwk.has_encrypted_key
                        ? <Tag color="processing">Published for Step CLI</Tag> : <Tag>Not published</Tag>,
                },
                {
                    key: "public", label: "Public key",
                    children: <Typography.Text copyable={{text: jwk.public_key}}>JSON Web Key</Typography.Text>,
                },
            ]}/>
            <Drawer open={open} size={480} destroyOnHidden title={`Change the key of ${provisioner.name}`} onClose={() => setOpen(false)}>
                <KeyForm provisioner={provisioner} onSaved={() => setOpen(false)}/>
            </Drawer>
        </Card>
    );
}
