import {
    ApiOutlined, FileTextOutlined, FilterOutlined, KeyOutlined, MenuOutlined, SafetyCertificateOutlined, SafetyOutlined,
    TeamOutlined, UserAddOutlined, UserOutlined,
} from "@ant-design/icons";
import {Alert, Button, Flex, Layout, Menu, Result, Spin, theme, Typography} from "antd";
import {Suspense, useState} from "react";
import {Link, Outlet, useLocation} from "react-router";

import {ApiError} from "../api/client";
import {useMe} from "../api/queries";
import {Brand} from "./Brand";
import {IndexAlerts} from "./IndexAlerts";
import {ThemeSwitch} from "./ThemeSwitch";

const MENU = [
    {key: "/certificates", icon: <SafetyCertificateOutlined/>, label: <Link to="/certificates">Certificates</Link>},
    {key: "/invitations", icon: <UserAddOutlined/>, label: <Link to="/invitations">Invitations</Link>},
    {
        key: "configuration", type: "group" as const, label: "Configuration", children: [
            {key: "/blueprints", icon: <FileTextOutlined/>, label: <Link to="/blueprints">Blueprints</Link>},
            {key: "/admins", icon: <SafetyOutlined/>, label: <Link to="/admins">Administrators</Link>},
        ],
    },
    {
        key: "step-ca", type: "group" as const, label: "Step CA", children: [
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

    return (
        <Layout style={{minHeight: "100%"}}>
            <Result
                status={refused ? "warning" : "error"}
                title={refused ? "You can't sign in to TinyPKI" : "TinyPKI is unavailable"}
                subTitle={error.message}
                extra={[
                    <Button key="retry" onClick={onRetry}>Try again</Button>,
                    refused && <Link key="code" to="/code"><Button type="primary">Redeem an invitation</Button></Link>,
                ]}
            />
        </Layout>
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

    return (
        <Layout style={{minHeight: "100%"}}>
            <Layout.Sider breakpoint="lg" onBreakpoint={setNarrow} collapsed={narrow && !menuOpen} trigger={null}
                          collapsedWidth={0} width={232} theme="light"
                          style={{position: narrow ? "fixed" : "sticky", top: narrow ? 56 : 0, bottom: 0,
                              height: narrow ? "auto" : "100vh", zIndex: 10}}>
                <Flex vertical justify="space-between" style={{height: "100%", overflowY: "auto"}}>
                    <div>
                        <div style={{padding: "20px 24px 12px"}}>{!narrow && <Brand/>}</div>
                        <Menu mode="inline" items={MENU} selectedKeys={[`/${pathname.split("/")[1]}`]}
                              onClick={() => setMenuOpen(false)}
                              style={{borderInlineEnd: 0, background: "transparent"}}/>
                    </div>
                    <Flex vertical gap={12} style={{padding: "16px 24px"}}>
                        <Flex gap={8} align="center">
                            <UserOutlined/>
                            <Typography.Text ellipsis={{tooltip: true}}>{me.identity}</Typography.Text>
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
