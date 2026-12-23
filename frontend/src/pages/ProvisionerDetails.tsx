import {DeleteOutlined} from "@ant-design/icons";
import {Alert, App, Button, Card, Flex, Skeleton, Tag, Tooltip, Typography} from "antd";
import {useState} from "react";
import {Link, useNavigate, useParams} from "react-router";

import {useDeleteStepProvisioner, useStepProvisioner, useStepProvisioners} from "../api/queries";
import type {StepProvisionerDetails} from "../api/types";
import {ConfirmModal} from "../components/ConfirmModal";
import {ForgetProvisionerButton} from "../components/ForgetProvisioner";
import {ManagedOnly} from "../components/ManagedOnly";
import {Page, QueryError} from "../components/Page";
import {RegisterProvisionerDrawer} from "../components/ProvisionerForms";
import {ProvisionerKey} from "../components/ProvisionerKey";
import {ProvisionerSettings} from "../components/ProvisionerSettings";
import {SignInPermissionButton} from "../components/SignInPermission";
import {Webhooks} from "../components/Webhooks";

function InTinyPKI({provisioner}: { provisioner: StepProvisionerDetails }) {
    const {data: all} = useStepProvisioners();
    const [open, setOpen] = useState(false);
    const published = provisioner.jwk?.has_encrypted_key;

    return (
        <Card title="Use in TinyPKI">
            <Flex justify="space-between" align="center" gap={16} wrap>
                <Typography.Text style={{flex: "1 1 320px"}}>
                    {provisioner.registered
                        ? "TinyPKI holds the provisioner's key. Blueprints can issue certificates through it."
                        : `TinyPKI doesn't hold the provisioner's key, so blueprints can't use it.${published ? "" : " Step CA has to publish the encrypted key first."}`}
                </Typography.Text>
                {provisioner.registered
                    ? <ForgetProvisionerButton provisioner={provisioner}/>
                    : <Button disabled={!published || !all} onClick={() => setOpen(true)}>Use in TinyPKI</Button>}
            </Flex>
            {provisioner.registered && (
                <Flex justify="space-between" align="center" gap={16} wrap style={{marginTop: 16}}>
                    <Typography.Text style={{flex: "1 1 320px"}}>
                        {provisioner.allows_sign_in
                            ? "Administrators can sign in to this panel with certificates issued through it."
                            : "Certificates issued through it can't sign in to this panel, whatever their name."}
                    </Typography.Text>
                    <SignInPermissionButton provisioner={provisioner}/>
                </Flex>
            )}
            <RegisterProvisionerDrawer open={open} onClose={() => setOpen(false)} names={[provisioner.name]}
                                       isFirst={!all?.some((o) => o.registered)}/>
        </Card>
    );
}

function DeleteButton({provisioner}: { provisioner: StepProvisionerDetails }) {
    const {message} = App.useApp();
    const navigate = useNavigate();
    const remove = useDeleteStepProvisioner();
    const [open, setOpen] = useState(false);
    const {name, registered, step_admins} = provisioner;
    const obstacle = registered ? "Stop using it in TinyPKI first."
        : step_admins.length ? `CA administrators sign in with it: ${step_admins.join(", ")}.` : null;

    return (
        <>
            <Tooltip title={obstacle}>
                <Button danger icon={<DeleteOutlined/>} disabled={obstacle !== null} onClick={() => setOpen(true)}>Delete</Button>
            </Tooltip>
            <ConfirmModal open={open} title={`Delete provisioner ${name} from Step CA?`} okText="Delete" expected={name}
                          onClose={() => setOpen(false)}
                          onConfirm={async () => {
                              await remove.mutateAsync(name);
                              message.success("Provisioner deleted");
                              void navigate("/provisioners");
                          }}>
                <Typography.Paragraph>
                    This can't be undone. Certificates issued through it stay valid until they expire, but can't be
                    renewed{provisioner.type === "ACME" && ", and ACME clients that use it stop working"}.
                </Typography.Paragraph>
                {provisioner.used_by_proxy && <ProxyWarning/>}
            </ConfirmModal>
        </>
    );
}

const ProxyWarning = () => (
    <Alert type="warning" showIcon style={{marginBottom: 16}} title="This panel's own certificate comes from this provisioner"
           description="If the bundled Caddy can't renew it, the panel stops being available when the certificate expires. Caddy uses the http-01 or tls-alpn-01 challenge at /acme/acme/directory."/>
);

function Details({provisioner}: { provisioner: StepProvisionerDetails }) {
    return (
        <>
            {provisioner.used_by_proxy && <ProxyWarning/>}
            {provisioner.is_own && (
                <Alert type="info" showIcon title="TinyPKI manages Step CA through this provisioner"
                       description="Settings with which TinyPKI couldn't do that any more are reverted automatically. Its key and name can't be changed, and it can't have webhooks. When TinyPKI's bootstrap runs again, it restores the certificate template and validity it needs."/>
            )}
            <ProvisionerSettings provisioner={provisioner}/>
            {provisioner.jwk && <ProvisionerKey provisioner={provisioner}/>}
            {provisioner.jwk && <InTinyPKI provisioner={provisioner}/>}
            {!provisioner.is_own && (
                <Webhooks provisioner={provisioner.name} webhooks={provisioner.webhooks} isAcme={provisioner.type === "ACME"}/>
            )}
        </>
    );
}

function Loader({name}: { name: string }) {
    const {data, error, refetch} = useStepProvisioner(name);

    return (
        <Page
            title={name}
            description={
                <Flex gap={8} align="center" component="span">
                    <Link to="/provisioners">Provisioners</Link>
                    {data && <Tag style={{margin: 0}}>{data.type}</Tag>}
                    {data?.is_default && <Tag style={{margin: 0}} color="processing">Default</Tag>}
                </Flex>
            }
            actions={data && <DeleteButton provisioner={data}/>}
        >
            <QueryError error={error} onRetry={() => void refetch()}/>
            {data ? <Details provisioner={data}/> : !error && <Card><Skeleton active/></Card>}
        </Page>
    );
}

export default function ProvisionerDetailsPage() {
    const {name = ""} = useParams();
    // forms start anew for another provisioner
    return <ManagedOnly><Loader key={name} name={name}/></ManagedOnly>;
}
