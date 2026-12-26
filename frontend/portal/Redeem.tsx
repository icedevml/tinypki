import {DownloadOutlined, LoginOutlined} from "@ant-design/icons";
import {Alert, Button, Card, Descriptions, Divider, Flex, Form, Input, Layout, Skeleton, Steps, Typography} from "antd";
import {type ReactNode, useEffect, useState} from "react";
import {useSearchParams} from "react-router";

import type {Enrollment, EnrollmentStep, Offer, RedeemInit} from "../src/api/types";
import {Brand} from "../src/components/Brand";
import {Tags} from "../src/components/Tags";
import {ThemeSwitch} from "../src/components/ThemeSwitch";
import {formatDuration} from "../src/lib/duration";
import {
    downloadBundle, endEnrollment, getEnrollment, getRedeemOptions, initRedeem, type IssuedBundle, normalizeRedeemCode,
    redeem, type RedeemOptions, sendCode, signInUrl, startRedeem, verifyCode,
} from "../src/lib/redeem";

type Stage =
    | { name: "loading" | "code" }
    | { name: "confirm"; enrollment: Enrollment }
    | { name: "request"; init: RedeemInit }
    | { name: "password" | "verify" | "download"; bundle: IssuedBundle };

const STEP: Record<Stage["name"], number> = {loading: 0, code: 0, confirm: 0, request: 1, password: 2, verify: 2, download: 3};

/** For collaborators who get a certificate without an invitation. */
function SelfServiceButtons({providers, only}: { providers: string[]; only: boolean }) {
    return providers.length > 0 && (
        <Flex vertical gap={12}>
            {!only && <Divider plain style={{margin: 0}}>or, without a code</Divider>}
            {providers.map((name) => (
                <Button key={name} size="large" icon={<LoginOutlined/>} href={signInUrl(name)} block>Sign in with {name}</Button>
            ))}
        </Flex>
    );
}

/** A one-time code sent by e-mail or SMS. */
function CodeConfirmation({step, onDone}: { step: EnrollmentStep; onDone: () => Promise<void> }) {
    const [sent, setSent] = useState(false);
    const [error, setError] = useState<Error | null>(null);
    const [busy, setBusy] = useState(false);
    const [form] = Form.useForm<{ code: string }>();

    const run = async (action: () => Promise<unknown>) => {
        setBusy(true);
        setError(null);

        try {
            await action();
        } catch (e) {
            setError(e as Error);
        } finally {
            setBusy(false);
        }
    };

    const send = () => run(async () => {
        await sendCode(step.id);
        form.resetFields();
        setSent(true);
    });

    return (
        <Form form={form} layout="vertical" requiredMark={false}
              onFinish={({code}) => run(async () => {
                  await verifyCode(step.id, code);
                  await onDone();
              })}>
            <Flex vertical gap={16}>
                <Typography.Text>
                    {sent ? "Enter the code sent to " : `Confirm your ${step.type === "EMAIL" ? "e-mail address" : "phone number"}: `}
                    <strong>{step.hint}</strong>
                </Typography.Text>
                {sent && (
                    <Form.Item name="code" style={{margin: 0}} normalize={(value: string) => value.replace(/\D/g, "").slice(0, 6)}
                               rules={[{required: true, len: 6, message: "The code has 6 digits"}]} validateTrigger="onSubmit">
                        <Input className="mono" size="large" inputMode="numeric" autoComplete="one-time-code" autoFocus
                               aria-label="Code" placeholder="123456"/>
                    </Form.Item>
                )}
                {error && <Alert type="error" showIcon title={error.message}/>}
                {sent
                    ? <Flex vertical gap={8}>
                        <Button type="primary" size="large" htmlType="submit" loading={busy} block>Confirm</Button>
                        <Button type="link" disabled={busy} onClick={() => void send()} block>Send another code</Button>
                    </Flex>
                    : <Button type="primary" size="large" loading={busy} onClick={() => void send()} block>
                        {step.type === "EMAIL" ? "Send a code by e-mail" : "Send a code by SMS"}
                    </Button>}
            </Flex>
        </Form>
    );
}

function OfferCard({offer, onChoose}: { offer: Offer; onChoose: (offer: Offer) => Promise<void> }) {
    const [error, setError] = useState<Error | null>(null);
    const [busy, setBusy] = useState(false);

    const choose = async () => {
        setBusy(true);
        setError(null);

        try {
            await onChoose(offer);
        } catch (e) {
            setError(e as Error);
            setBusy(false);
        }
    };

    return (
        <Card size="small" title={offer.blueprint}>
            <Flex vertical gap={12}>
                {(offer.common_name || offer.subject_alt_names.length > 0) && (
                    <Descriptions column={1} size="small" items={[
                        ...(offer.common_name ? [{key: "cn", label: "Name", children: offer.common_name}] : []),
                        ...(offer.subject_alt_names.length
                            ? [{key: "sans", label: "Alternative names", children: <Tags values={offer.subject_alt_names}/>}] : []),
                        {key: "validity", label: "Validity", children: formatDuration(offer.not_after)},
                    ]}/>
                )}
                {(offer.problem || error) && <Alert type="warning" showIcon title={error?.message ?? offer.problem}/>}
                {!offer.problem && (
                    <Button type="primary" loading={busy} onClick={() => void choose()} block>Get this certificate</Button>
                )}
            </Flex>
        </Card>
    );
}

/** Signing in with an identity provider and confirming addresses, for an invitation or instead of one. */
function ConfirmStep({enrollment, reload, onDone, onRestart}: {
    enrollment: Enrollment;
    reload: () => Promise<void>;
    onDone: (init: RedeemInit) => void;
    onRestart: () => void;
}) {
    const [confirming, setConfirming] = useState<string | null>(null);
    const {account, provider, error, offers} = enrollment;
    const isInvitation = enrollment.kind === "INVITATION";
    // the steps of a self-service certificate begin once it has been chosen
    const chosen = offers.find((o) => o.blueprint === confirming);
    const step = (isInvitation ? enrollment.steps : chosen?.steps ?? [])[0];
    const [failure, setFailure] = useState<Error | null>(null);
    const ready = isInvitation ? !step : !!chosen && !step && !chosen.problem;

    useEffect(() => {
        let current = true;

        if (ready) {
            startRedeem(isInvitation ? undefined : confirming!).then(
                (init) => current && onDone(init), (e: Error) => current && setFailure(e));
        }

        return () => {
            current = false;
        };
        // onDone only changes the page's state
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [ready, isInvitation, confirming]);

    const signIn = (label: string, chooseAccount: boolean) => (
        <Button type="primary" size="large" icon={<LoginOutlined/>} block
                href={signInUrl(isInvitation ? null : provider, chooseAccount)}>{label}</Button>
    );

    let content: ReactNode;

    if (failure) {
        content = <Alert type="error" showIcon title={failure.message}/>;
    } else if (error) {
        content = signIn(`Sign in with ${provider} again`, true);
    } else if (step?.type === "SIGN_IN") {
        content = <>
            <Typography.Text>This invitation requires signing in with your {step.provider} account.</Typography.Text>
            {signIn(`Sign in with ${step.provider}`, false)}
        </>;
    } else if (step) {
        content = <CodeConfirmation key={step.id} step={step} onDone={reload}/>;
    } else if (ready) {
        content = <Skeleton active/>;
    } else if (!isInvitation && !account) {
        // came back without finishing
        content = signIn(`Sign in with ${provider}`, false);
    } else if (!offers.length) {
        content = <>
            <Alert type="warning" showIcon title="There's no certificate for this account"
                   description={`Your ${provider} account doesn't meet the conditions. If you have an invitation code, start over and enter it.`}/>
            {signIn("Use another account", true)}
        </>;
    } else {
        content = offers.map((offer) => (
            <OfferCard key={offer.blueprint} offer={offer} onChoose={async ({blueprint}) => setConfirming(blueprint)}/>
        ));
    }

    return (
        <Flex vertical gap={20}>
            {error && <Alert type="error" showIcon title={error}/>}
            {account && (
                <Typography.Text type="secondary">
                    Signed in with {provider} as <strong>{account.username ?? account.email ?? account.name}</strong>
                </Typography.Text>
            )}
            {content}
            <Button type="link" onClick={onRestart} block>Start over</Button>
        </Flex>
    );
}

function CodeStep({notice, onDone}: { notice: string | null; onDone: (init: RedeemInit) => Promise<void> }) {
    const [error, setError] = useState<Error | null>(null);
    const [busy, setBusy] = useState(false);
    const [options, setOptions] = useState<RedeemOptions | null>(null);

    useEffect(() => {
        // the form for the code works without them
        getRedeemOptions().then(setOptions, () => setOptions({providers: [], invitations: true}));
    }, []);

    if (!options) {
        return <Skeleton active/>;
    }

    const submit = async ({code}: { code: string }) => {
        setBusy(true);
        setError(null);

        try {
            await onDone(await initRedeem(code));
        } catch (e) {
            setError(e as Error);
            setBusy(false);
        }
    };

    return <>
        {notice && <Alert type="warning" showIcon title={notice}/>}
        {!options.invitations && (
            <Alert type="info" showIcon title="Invitation codes are turned off here"
                   description={options.providers.length ? "Sign in to get your certificate." : "Contact the administrator to get a certificate."}/>
        )}
        {options.invitations && <Form layout="vertical" onFinish={submit} requiredMark={false}>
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
        </Form>}
        <SelfServiceButtons providers={options.providers} only={!options.invitations}/>
    </>;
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
            {downloaded && (
                <Typography.Text type="secondary">
                    If websites don't ask for the certificate after it has been installed, restart the browser or try a
                    private (incognito) window.
                </Typography.Text>
            )}
        </Flex>
    );
}

// what the address says after a sign-in that led nowhere
const SIGN_IN_NOTICES: Partial<Record<string, string>> = {
    expired: "Signing in took too long or was started in another browser. Try again.",
    failed: "Signing in isn't possible at the moment. Try again in a few minutes.",
};

export default function Redeem() {
    const [stage, setStage] = useState<Stage>({name: "loading"});
    const [params, setParams] = useSearchParams();
    const [notice] = useState(() => SIGN_IN_NOTICES[params.get("sign-in") ?? ""] ?? null);
    let content: ReactNode;

    const reload = async () => {
        const enrollment = await getEnrollment();
        setStage(enrollment.active ? {name: "confirm", enrollment} : {name: "code"});
    };

    useEffect(() => {
        if (params.has("sign-in")) {
            setParams({}, {replace: true});
        }

        // continues after the redirect from an identity provider
        reload().catch(() => setStage({name: "code"}));
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, []);

    const restart = async () => {
        // the cookie expires by itself if this fails
        await endEnrollment().catch(() => undefined);
        setStage({name: "code"});
    };

    switch (stage.name) {
        case "loading":
            content = <Skeleton active/>;
            break;
        case "code":
            content = <CodeStep notice={notice} onDone={async (init) => {
                if (init.steps.length) {
                    await reload();
                } else {
                    setStage({name: "request", init});
                }
            }}/>;
            break;
        case "confirm":
            content = <ConfirmStep enrollment={stage.enrollment} reload={reload} onRestart={() => void restart()}
                                   onDone={(init) => setStage({name: "request", init})}/>;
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
                        <Steps className="redeem-steps" size="small" current={STEP[stage.name]} titlePlacement="vertical" responsive={false}
                               items={["Authentication", "Request", "Password", "Download"].map((title) => ({title}))}/>
                        {content}
                    </Flex>
                </Card>
            </Flex>
        </Layout>
    );
}
