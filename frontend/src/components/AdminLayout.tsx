import {
    ApiOutlined, AppstoreOutlined, FileTextOutlined, FilterOutlined, IdcardOutlined, KeyOutlined, LoginOutlined, MenuOutlined,
    SafetyCertificateOutlined, SafetyOutlined, TeamOutlined, UserAddOutlined, UsergroupAddOutlined, UserOutlined,
} from "@ant-design/icons";
import {Alert, Button, Flex, Layout, Menu, Result, Spin, theme, Typography} from "antd";
import {Suspense, useState} from "react";
import {Link, Outlet, useLocation} from "react-router";

import {ApiError} from "../api/client";
import {useMe} from "../api/queries";
import type {Me} from "../api/types";
import {hasDownloadedCertificate} from "../lib/redeem";
import {Brand} from "./Brand";
import {ROLES} from "./Tags";
import {IndexAlerts} from "./IndexAlerts";
import {ThemeSwitch} from "./ThemeSwitch";

/** Operators only see what isn't marked with adminOnly; the API refuses the rest. */
const MENU = [
    {key: "/certificates", icon: <SafetyCertificateOutlined/>, label: <Link to="/certificates">Certificates</Link>},
    {key: "/invitations", icon: <UserAddOutlined/>, label: <Link to="/invitations">Invitations</Link>},
    {key: "/accounts", icon: <IdcardOutlined/>, label: <Link to="/accounts">Accounts</Link>},
    {
        key: "configuration", adminOnly: true, type: "group" as const, label: "Configuration", children: [
            {key: "/blueprints", icon: <FileTextOutlined/>, label: <Link to="/blueprints">Blueprints</Link>},
            {
                key: "/identity-providers", icon: <LoginOutlined/>,
                label: <Link to="/identity-providers">Identity providers</Link>,
            },
            {key: "/admins", icon: <SafetyOutlined/>, label: <Link to="/admins">Panel users</Link>},
        ],
    },
    {
        key: "gateway", adminOnly: true, type: "group" as const, label: "Services", children: [
            {key: "/services", icon: <AppstoreOutlined/>, label: <Link to="/services">Services</Link>},
            {key: "/access-groups", icon: <UsergroupAddOutlined/>, label: <Link to="/access-groups">Access groups</Link>},
        ],
    },
    {
        key: "step-ca", adminOnly: true, type: "group" as const, label: "Step CA", children: [
            {key: "/provisioners", icon: <KeyOutlined/>, label: <Link to="/provisioners">Provisioners</Link>},
            {key: "/name-policy", icon: <FilterOutlined/>, label: <Link to="/name-policy">Name policy</Link>},
            {key: "/step-admins", icon: <TeamOutlined/>, label: <Link to="/step-admins">CA administrators</Link>},
        ],
    },
    {
        key: "help", type: "group" as const, label: "Help", children: [
            {
                key: "docs", icon: <ApiOutlined/>,
                label: <a href="/public/docs" target="_blank" rel="noreferrer">API documentation</a>,
            },
        ],
    },
];

function SignInProblem({error, onRetry}: { error: Error; onRetry: () => void }) {
    const refused = error instanceof ApiError && (error.status === 401 || error.status === 403);
    const noCertificate = error instanceof ApiError && error.code === "AUTH_NO_CLIENT_CERT";

    return (
        <Layout style={{minHeight: "100%"}}>
            <Result
                status={refused ? "warning" : "error"}
                title={refused ? "You can't sign in to TinyPKI" : "TinyPKI is unavailable"}
                subTitle={error.message}
                extra={[
                    <Button key="retry" onClick={onRetry}>Try again</Button>,
                    refused && <Link key="code" to="/access"><Button type="primary">Redeem an invitation</Button></Link>,
                ]}
            >
                {noCertificate && hasDownloadedCertificate() && (
                    <Alert type="info" showIcon title="Have you just installed your certificate?"
                           description="Restart the browser: close all of its windows and open this page again. If that doesn't help, try a private (incognito) window. Browsers remember that no certificate was chosen before."/>
                )}
            </Result>
        </Layout>
    );
}

/** The certificate is fine, it's just not for this panel. */
function SignedIn({me}: { me: Me }) {
    return (
        <Layout style={{minHeight: "100%"}}>
            <title>Signed in · TinyPKI</title>
            <Result
                status="success"
                title="Your certificate works"
                subTitle={<>You're signed in as <strong>{me.identity}</strong> and can use {me.services.length
                    ? "these services." : "the services that accept your certificate."}</>}
                extra={me.landing_url && (
                    <Button type={me.services.length ? "default" : "primary"} size="large" href={me.landing_url}>Continue</Button>
                )}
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
        </Layout>
    );
}

/** Pages that operators can't use, e.g. opened from a link. */
export function AdminOnly() {
    const {data: me} = useMe();

    return me?.role === "ADMIN" ? <Outlet/> : (
        <Result status="403" title="Only for administrators" subTitle="You're an operator of this panel."
                extra={<Link to="/certificates"><Button type="primary">Go to certificates</Button></Link>}/>
    );
}

export function AdminLayout() {
    const {data: me, error, refetch} = useMe();
    const {pathname} = useLocation();
    const {token} = theme.useToken();
    // on narrow screens the menu is hidden behind a button
    const [narrow, setNarrow] = useState(false);
    const [menuOpen, setMenuOpen] = useState(false);

    if (!me) {
        return error ? <SignInProblem error={error} onRetry={() => void refetch()}/> : <Spin fullscreen/>;
    }

    if (!me.role) {
        return <SignedIn me={me}/>;
    }

    const menu = MENU.filter((item) => me.role === "ADMIN" || !("adminOnly" in item))
        .map((item) => "adminOnly" in item ? {...item, adminOnly: undefined} : item);

    return (
        <Layout style={{minHeight: "100%"}}>
            <Layout.Sider breakpoint="lg" onBreakpoint={setNarrow} collapsed={narrow && !menuOpen} trigger={null}
                          collapsedWidth={0} width={232} theme="light"
                          style={{position: narrow ? "fixed" : "sticky", top: narrow ? 56 : 0, bottom: 0,
                              height: narrow ? "auto" : "100vh", zIndex: 10}}>
                <Flex vertical justify="space-between" style={{height: "100%", overflowY: "auto"}}>
                    <div>
                        <div style={{padding: "20px 24px 12px"}}>{!narrow && <Brand/>}</div>
                        <Menu mode="inline" items={menu} selectedKeys={[`/${pathname.split("/")[1]}`]}
                              onClick={() => setMenuOpen(false)}
                              style={{borderInlineEnd: 0, background: "transparent"}}/>
                    </div>
                    <Flex vertical gap={12} style={{padding: "16px 24px"}}>
                        <Flex gap={8} align="center">
                            <UserOutlined/>
                            <Flex vertical style={{minWidth: 0}}>
                                <Typography.Text ellipsis={{tooltip: true}}>{me.identity}</Typography.Text>
                                <Typography.Text type="secondary" style={{fontSize: 12}}>{ROLES[me.role].label}</Typography.Text>
                            </Flex>
                        </Flex>
                        <ThemeSwitch/>
                    </Flex>
                </Flex>
            </Layout.Sider>
            <Layout.Content style={{padding: `${narrow ? 72 : 28}px clamp(16px, 3vw, 40px) 48px`, minWidth: 0}}>
                {narrow && (
                    <Flex align="center" gap={12} className="top-bar" style={{
                        background: token.colorBgContainer,
                        borderBottom: `1px solid ${token.colorBorderSecondary}`,
                    }}>
                        <Button type="text" icon={<MenuOutlined/>} aria-label="Menu" aria-expanded={menuOpen}
                                onClick={() => setMenuOpen(!menuOpen)}/>
                        <Brand/>
                    </Flex>
                )}
                <Flex vertical gap={20}>
                    {me.is_debug && (
                        <Alert type="error" showIcon title="Debug mode: authentication is disabled"
                               description="UNSAFE_OVERRIDE_CLIENT_CN is set. Never use it in production."/>
                    )}
                    <IndexAlerts/>
                    <Suspense fallback={<Spin/>}><Outlet/></Suspense>
                </Flex>
            </Layout.Content>
        </Layout>
    );
}
