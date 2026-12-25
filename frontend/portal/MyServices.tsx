import {AppstoreOutlined} from "@ant-design/icons";
import {Alert, Button, Flex, Layout, Result, Spin} from "antd";
import type {ReactNode} from "react";
import {Link} from "react-router";

import {ApiError} from "../src/api/client";
import {useMe} from "../src/api/queries";
import type {Me} from "../src/api/types";
import {Brand} from "../src/components/Brand";
import {ThemeSwitch} from "../src/components/ThemeSwitch";
import {hasDownloadedCertificate} from "../src/lib/redeem";

function NotSignedIn({error, onRetry}: { error: Error; onRetry: () => void }) {
    const refused = error instanceof ApiError && (error.status === 401 || error.status === 403);
    const noCertificate = error instanceof ApiError && error.code === "AUTH_NO_CLIENT_CERT";

    return (
        <Result
            status={noCertificate ? "info" : refused ? "warning" : "error"}
            title={noCertificate ? "You need a certificate" : refused ? "Your certificate can't be used" : "This page is unavailable"}
            subTitle={noCertificate ? "With a certificate in your browser, you find the services you can use here." : error.message}
            extra={[
                refused && <Link key="access" to="/access"><Button type="primary" size="large">Get a certificate</Button></Link>,
                <Button key="retry" size="large" onClick={onRetry}>Try again</Button>,
            ]}
        >
            {noCertificate && hasDownloadedCertificate() && (
                <Alert type="info" showIcon title="Have you just installed your certificate?"
                       description="Restart the browser: close all of its windows and open this page again. If that doesn't help, try a private (incognito) window. Browsers remember that no certificate was chosen before."/>
            )}
        </Result>
    );
}

const SignedIn = ({me}: { me: Me }) => (
    <Result
        status="success"
        title="Your certificate works"
        subTitle={<>You're signed in as <strong>{me.identity}</strong> and can use {me.services.length
            ? "these services." : "the services that accept your certificate."}</>}
        extra={(me.landing_url || me.panel_url) && [
            me.landing_url && (
                <Button key="landing" type={me.services.length ? "default" : "primary"} size="large" href={me.landing_url}>Continue</Button>
            ),
            // reachable from the intranet only, as a rule
            me.panel_url && <Button key="panel" size="large" href={me.panel_url}>Open TinyPKI's panel</Button>,
        ]}
    >
        {me.services.length > 0 && (
            <Flex component="ul" gap={12} wrap justify="center" style={{listStyle: "none", margin: 0, padding: 0}}>
                {me.services.map(({name, url}) => (
                    <li key={url}>
                        <Button size="large" icon={<AppstoreOutlined/>} href={url} style={{minWidth: 180}}>{name}</Button>
                    </li>
                ))}
            </Flex>
        )}
    </Result>
);

export function MyServices() {
    const {data: me, error, refetch} = useMe();
    let content: ReactNode = <Spin fullscreen/>;

    if (me) {
        content = <SignedIn me={me}/>;
    } else if (error) {
        content = <NotSignedIn error={error} onRetry={() => void refetch()}/>;
    }

    return (
        <Layout style={{minHeight: "100%"}}>
            <title>Your services · TinyPKI</title>
            <Flex vertical gap={24} style={{width: "min(760px, 100% - 32px)", margin: "0 auto", padding: "40px 0"}}>
                <Flex justify="space-between" align="center"><Brand/><ThemeSwitch/></Flex>
                {content}
            </Flex>
        </Layout>
    );
}
