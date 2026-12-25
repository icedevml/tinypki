import {Alert, App, Button, Checkbox, Drawer, Flex, Form, Input, Radio, Select} from "antd";
import {useNavigate} from "react-router";

import {useCreateProvisioner, useCreateStepProvisioner} from "../api/queries";
import type {ProvisionerKey, ProvisionerKeyAlgorithm, ProvisionerType} from "../api/types";
import {provisionerUrl} from "../lib/stepca";

export const MIN_PASSWORD = 8;

const KEY_ALGORITHMS: { value: ProvisionerKeyAlgorithm; label: string }[] = [
    {value: "EC P-384", label: "EC P-384 (recommended)"}, {value: "RSA 2048", label: "RSA 2048"},
    {value: "RSA 3072", label: "RSA 3072"}, {value: "RSA 4096", label: "RSA 4096"}, {value: "EC P-256", label: "EC P-256"},
    {value: "EC P-521", label: "EC P-521"}, {value: "Ed25519", label: "Ed25519 (EdDSA)"},
];

export const DEFAULT_KEY_ALGORITHM = KEY_ALGORITHMS[0].value;

interface DrawerProps {
    open: boolean;
    onClose: () => void;
}

/** Creates a provisioner with Step CA's default settings; the rest is set on its page. */
export const CreateProvisionerDrawer = ({open, onClose}: DrawerProps) => (
    <Drawer open={open} size={480} destroyOnHidden title="Create provisioner" onClose={onClose}><CreateForm/></Drawer>
);

interface CreateValues {
    name: string;
    type: ProvisionerType;
    mode: "generate" | "import";
    register: boolean;
    algorithm: ProvisionerKeyAlgorithm;
    password?: string;
    public_key?: string;
    encrypted_key?: string;
}

function CreateForm() {
    const {message} = App.useApp();
    const navigate = useNavigate();
    const create = useCreateStepProvisioner();
    const [form] = Form.useForm<CreateValues>();
    const type = Form.useWatch("type", form);
    const mode = Form.useWatch("mode", form);
    const register = Form.useWatch("register", form);

    const submit = async (values: CreateValues) => {
        const name = values.name.trim();

        try {
            await create.mutateAsync(values.type === "ACME"
                ? {name, type: "ACME", acme: {
                    force_cn: false, require_eab: false, challenges: [], attestation_formats: [], attestation_roots: "",
                    terms_of_service: null, website: null, caa_identities: [],
                }}
                : {name, type: "JWK", key: keyFromForm(values), register_in_tinypki: mode === "generate" && values.register});
            message.success("Provisioner created");
            void navigate(provisionerUrl(name));
        } catch {
            // shown below the form
        }
    };

    return (
        <Form form={form} layout="vertical" onFinish={submit}
              initialValues={{type: "ACME", mode: "generate", register: true, algorithm: DEFAULT_KEY_ALGORITHM}}>
            <Form.Item name="type" label="Type">
                <Radio.Group optionType="button" options={["ACME", "JWK"]}/>
            </Form.Item>
            <Alert type="info" style={{marginBottom: 24}} title={type === "JWK"
                ? "Certificates are issued with a key: by TinyPKI, or by anyone who has the key's password, with Step CLI."
                : "Servers obtain and renew certificates automatically, after proving that they control the name."}/>
            <Form.Item name="name" label="Name" rules={[{required: true, whitespace: true}]}
                       extra={type === "ACME" && "Part of the ACME directory's address, which is shown after the provisioner is created: /acme/<name>/directory."}>
                <Input autoComplete="off"/>
            </Form.Item>
            {type === "JWK" && (
                <>
                    <Form.Item name="mode" label="Key">
                        <Radio.Group options={[
                            {value: "generate", label: "Generate a new one"}, {value: "import", label: "Use an existing one"},
                        ]}/>
                    </Form.Item>
                    {mode === "generate" && (
                        <Form.Item name="register" valuePropName="checked"
                                   extra="Only TinyPKI has the key, and issues certificates with it. Otherwise you set a password, for use in Step CLI.">
                            <Checkbox>Use it in TinyPKI</Checkbox>
                        </Form.Item>
                    )}
                    <KeyFields mode={mode} password={register ? "hidden" : "required"}/>
                </>
            )}
            <Flex vertical gap={16}>
                {create.error && <Alert type="error" showIcon title={create.error.message}/>}
                <Button type="primary" htmlType="submit" loading={create.isPending} block>Create provisioner</Button>
            </Flex>
        </Form>
    );
}

type KeyValues = Pick<CreateValues, "mode" | "algorithm" | "password" | "public_key" | "encrypted_key">;

export const keyFromForm = (values: KeyValues): ProvisionerKey =>
    values.mode === "generate"
        ? {mode: "generate", algorithm: values.algorithm, password: values.password || null}
        : {mode: "import", public_key: values.public_key ?? "", encrypted_key: values.encrypted_key ?? ""};

/** Fields named algorithm, password, public_key and encrypted_key. */
export const KeyFields = ({mode, password}: {
    mode: string; password: "required" | "optional" | "hidden";
}) => mode === "generate" ? (
    <>
        <Form.Item name="algorithm" label="Key algorithm" rules={[{required: true}]}
                   extra="Signs requests for certificates. Keys of the certificates themselves are chosen in blueprints.">
            <Select options={KEY_ALGORITHMS}/>
        </Form.Item>
        {password !== "hidden" && (
            <Form.Item name="password" label="Password" rules={[{required: password === "required"}, {min: MIN_PASSWORD}]}
                       extra={`${password === "required" ? "" : "Optional. "}With a password, Step CA publishes the key encrypted with it, so that the provisioner works in Step CLI. TinyPKI doesn't store the password.`}>
                <Input.Password autoComplete="new-password"/>
            </Form.Item>
        )}
    </>
) : (
    <>
        <Form.Item name="public_key" label="Public key" rules={[{required: true, whitespace: true}]}
                   extra="JSON Web Key or PEM. Never paste an unencrypted private key.">
            <Input.TextArea className="mono" autoSize={{minRows: 4, maxRows: 12}} spellCheck={false}/>
        </Form.Item>
        <Form.Item name="encrypted_key" label="Encrypted private key"
                   extra="Optional. JWE created by step crypto jwk create. Step CA publishes it for Step CLI.">
            <Input.TextArea className="mono" autoSize={{minRows: 3, maxRows: 10}} spellCheck={false}/>
        </Form.Item>
    </>
);

/** Gives TinyPKI the key of a provisioner that exists in Step CA. */
export const RegisterProvisionerDrawer = ({open, onClose, isFirst, names}: DrawerProps & {
    isFirst: boolean; names: string[];
}) => (
    <Drawer open={open} size={440} destroyOnHidden title="Use a provisioner in TinyPKI" onClose={onClose}>
        <RegisterForm isFirst={isFirst} names={names} onSaved={onClose}/>
    </Drawer>
);

function RegisterForm({isFirst, names, onSaved}: { isFirst: boolean; names: string[]; onSaved: () => void }) {
    const {message} = App.useApp();
    const create = useCreateProvisioner();

    const submit = async (values: { name: string; password: string; make_default: boolean }) => {
        try {
            await create.mutateAsync(values);
            message.success("TinyPKI can use the provisioner now");
            onSaved();
        } catch {
            // shown below the form
        }
    };

    return (
        <Form layout="vertical" onFinish={submit}
              initialValues={{make_default: isFirst, name: names.length === 1 ? names[0] : undefined}}>
            <Form.Item name="name" label="Provisioner" rules={[{required: true}]}
                       extra="A JWK provisioner with an EC, RSA (2048 bits or more) or Ed25519 key, published by Step CA in encrypted form.">
                <Select options={names.map((value) => ({value}))} notFoundContent="No other JWK provisioners."/>
            </Form.Item>
            <Form.Item name="password" label="Password" rules={[{required: true}]}
                       extra="Decrypts the provisioner's key. TinyPKI stores the key, encrypted, and not the password.">
                <Input.Password autoComplete="new-password"/>
            </Form.Item>
            <Form.Item name="make_default" valuePropName="checked"
                       extra={isFirst ? "The first provisioner is always the default one." : "Used to revoke certificates."}>
                <Checkbox disabled={isFirst}>Make it the default provisioner</Checkbox>
            </Form.Item>
            <Flex vertical gap={16}>
                {create.error && <Alert type="error" showIcon title={create.error.message}/>}
                <Button type="primary" htmlType="submit" loading={create.isPending} block>Use in TinyPKI</Button>
            </Flex>
        </Form>
    );
}
