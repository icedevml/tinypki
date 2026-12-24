import {DownloadOutlined} from "@ant-design/icons";
import {Alert, Button, Card, Descriptions, Flex, Form, Input, Layout, Steps, Typography} from "antd";
import {type ReactNode, useState} from "react";

import type {RedeemInit} from "../api/types";
import {Brand} from "../components/Brand";
import {Tags} from "../components/Tags";
import {ThemeSwitch} from "../components/ThemeSwitch";
import {formatDuration} from "../lib/duration";
import {downloadBundle, initRedeem, type IssuedBundle, normalizeRedeemCode, redeem} from "../lib/redeem";

type Stage =
    | { name: "code" }
    | { name: "request"; init: RedeemInit }
    | { name: "password" | "verify" | "download"; bundle: IssuedBundle };

const STEP: Record<Stage["name"], number> = {code: 0, request: 1, password: 2, verify: 2, download: 3};

function CodeStep({onDone}: { onDone: (init: RedeemInit) => void }) {
    const [error, setError] = useState<Error | null>(null);
    const [busy, setBusy] = useState(false);

    const submit = async ({code}: { code: string }) => {
        setBusy(true);
        setError(null);

        try {
            onDone(await initRedeem(code));
        } catch (e) {
            setError(e as Error);
            setBusy(false);
        }
    };

    return (
        <Form layout="vertical" onFinish={submit} requiredMark={false}>
            <Form.Item name="code" label="Invitation code" normalize={normalizeRedeemCode} rules={[
                {required: true, message: "Enter the code you received"},
                {len: 24, message: "The code has 20 letters and digits"},
            ]} validateTrigger="onSubmit">
                <Input className="mono" size="large" placeholder="XXXX-XXXX-XXXX-XXXX-XXXX" autoComplete="off"
                       spellCheck={false} autoFocus/>
            </Form.Item>
            <Flex vertical gap={16}>
                {error && <Alert type="error" showIcon title={error.message}/>}
                <Button type="primary" size="large" htmlType="submit" loading={busy} block>Continue</Button>
            </Flex>
        </Form>
    );
}

function RequestStep({init, onDone}: { init: RedeemInit; onDone: (bundle: IssuedBundle) => void }) {
    const [error, setError] = useState<Error | null>(null);
    const [busy, setBusy] = useState(false);
    const {cn, sans, not_after, keygen_flow} = init.requirements;

    const submit = async () => {
        setBusy(true);

        try {
            onDone(await redeem(init));
        } catch (e) {
            console.error("Unable to obtain the certificate", e);
            setError(e as Error);
            setBusy(false);
        }
    };

    return (
        <Flex vertical gap={20}>
            <Descriptions column={1} bordered size="small" items={[
                ...(cn ? [{key: "cn", label: "Name", children: cn}] : []),
                {key: "sans", label: "Alternative names", children: <Tags values={sans}/>},
                {key: "validity", label: "Validity", children: formatDuration(not_after)},
            ]}/>
            <Typography.Text>
                {keygen_flow === "CLIENT_SIDE"
                    ? "Your private key will be generated in this browser and never leaves this device."
                    : "Your private key will be generated on the server and sent to you together with the certificate."}
            </Typography.Text>
            {error
                ? <Alert type="error" showIcon title="Your certificate couldn't be obtained" description={<>
                    <Typography.Paragraph>
                        Send the details below to the administrator, who may need to create a new invitation.
                    </Typography.Paragraph>
                    <pre className="mono pem" style={{whiteSpace: "pre-wrap"}}>{String(error.stack ?? error)}</pre>
                </>}/>
                : <Button type="primary" size="large" loading={busy} onClick={submit} block>Request certificate</Button>}
        </Flex>
    );
}

const PasswordStep = ({password, onDone}: { password: string; onDone: () => void }) => (
    <Flex vertical gap={20}>
        <Typography.Text>
            Your certificate is ready. This password protects its file; you'll need it once, during installation.
            Copy it to the clipboard and don't store it anywhere.
        </Typography.Text>
        <Typography.Text className="mono" copyable strong style={{fontSize: 26, textAlign: "center"}}>
            {password}
        </Typography.Text>
        <Button type="primary" size="large" onClick={onDone} block>I've copied the password</Button>
    </Flex>
);

const VerifyStep = ({password, onDone, onBack}: { password: string; onDone: () => void; onBack: () => void }) => (
    <Form layout="vertical" onFinish={onDone} requiredMark={false}>
        <Form.Item name="password" label="Paste the password to check that you have it" validateTrigger="onSubmit" rules={[{
            validator: async (_, value?: string) => {
                if (value?.trim() !== password) {
                    throw new Error("This isn't the right password. Copy it again.");
                }
            },
        }]}>
            <Input.Password size="large" autoComplete="off" autoFocus/>
        </Form.Item>
        <Flex vertical gap={8}>
            <Button type="primary" size="large" htmlType="submit" block>Check password</Button>
            <Button type="link" onClick={onBack} block>Show the password again</Button>
        </Flex>
    </Form>
);

function DownloadStep({bundle}: { bundle: IssuedBundle }) {
    const [downloaded, setDownloaded] = useState(false);

    return (
        <Flex vertical gap={20}>
            <Typography.Text>
                {downloaded
                    ? "Open the downloaded file to install the certificate, and paste the password when asked for it."
                    : "Download the file with your certificate and private key. It can't be downloaded again once you close this page."}
            </Typography.Text>
            <Button type={downloaded ? "default" : "primary"} size="large" icon={<DownloadOutlined/>} block
                    onClick={() => {
                        downloadBundle(bundle);
                        setDownloaded(true);
                    }}>
                {downloaded ? "Download again" : "Download certificate"}
            </Button>
        </Flex>
    );
}

export default function Redeem() {
    const [stage, setStage] = useState<Stage>({name: "code"});
    let content: ReactNode;

    switch (stage.name) {
        case "code":
            content = <CodeStep onDone={(init) => setStage({name: "request", init})}/>;
            break;
        case "request":
            content = <RequestStep init={stage.init} onDone={(bundle) => setStage({name: "password", bundle})}/>;
            break;
        case "password":
            content = <PasswordStep password={stage.bundle.password}
                                    onDone={() => setStage({name: "verify", bundle: stage.bundle})}/>;
            break;
        case "verify":
            content = <VerifyStep password={stage.bundle.password}
                                  onDone={() => setStage({name: "download", bundle: stage.bundle})}
                                  onBack={() => setStage({name: "password", bundle: stage.bundle})}/>;
            break;
        case "download":
            content = <DownloadStep bundle={stage.bundle}/>;
    }

    return (
        <Layout style={{minHeight: "100%"}}>
            <title>Get your certificate · TinyPKI</title>
            <Flex vertical gap={24} style={{width: "min(560px, 100% - 32px)", margin: "0 auto", padding: "40px 0"}}>
                <Flex justify="space-between" align="center"><Brand/><ThemeSwitch/></Flex>
                <Card>
                    <Flex vertical gap={24}>
                        <Typography.Title level={3} style={{margin: 0}}>Get your certificate</Typography.Title>
                        <Steps size="small" current={STEP[stage.name]} titlePlacement="vertical" responsive={false}
                               items={["Code", "Request", "Password", "Download"].map((title) => ({title}))}/>
                        {content}
                    </Flex>
                </Card>
            </Flex>
        </Layout>
    );
}
