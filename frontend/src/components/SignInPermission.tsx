import {LoginOutlined, StopOutlined} from "@ant-design/icons";
import {App, Button, Tooltip, Typography} from "antd";
import {useState} from "react";

import {useSetSignIn} from "../api/queries";
import type {StepProvisioner} from "../api/types";
import {ConfirmModal} from "./ConfirmModal";

/** Allows or forbids signing in to the panel with certificates of a provisioner registered in TinyPKI. */
export function SignInPermissionButton({provisioner, compact}: { provisioner: StepProvisioner; compact?: boolean }) {
    const {message} = App.useApp();
    const change = useSetSignIn();
    const [open, setOpen] = useState(false);
    const {name, allows_sign_in} = provisioner;
    const label = allows_sign_in ? "Forbid signing in" : "Allow signing in";
    const icon = allows_sign_in ? <StopOutlined/> : <LoginOutlined/>;

    return (
        <>
            {compact ? (
                <Tooltip title={`${label} to this panel`}>
                    <Button type="text" icon={icon} aria-label={`${label} with ${name}`} onClick={() => setOpen(true)}/>
                </Tooltip>
            ) : (
                <Button icon={icon} onClick={() => setOpen(true)}>{label}</Button>
            )}
            <ConfirmModal
                open={open} title={`${label} with certificates of ${name}?`} okText={label} expected={name}
                onClose={() => setOpen(false)}
                onConfirm={async () => {
                    await change.mutateAsync({name, allowed: !allows_sign_in});
                    message.success(allows_sign_in ? "The provisioner's certificates no longer sign in"
                        : "Administrators can sign in with the provisioner's certificates");
                }}
            >
                <Typography.Paragraph>
                    {allows_sign_in
                        ? "Administrators whose certificates were issued through this provisioner will no longer be able to sign in to this panel with them."
                        : "Anyone who has this provisioner's password can issue a certificate with an administrator's name, with Step CLI, and will be able to sign in to this panel."}
                </Typography.Paragraph>
            </ConfirmModal>
        </>
    );
}
