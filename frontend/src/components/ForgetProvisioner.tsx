import {DisconnectOutlined} from "@ant-design/icons";
import {Alert, App, Button, Tooltip, Typography} from "antd";
import {useState} from "react";

import {useDeleteProvisioner} from "../api/queries";
import type {StepProvisioner} from "../api/types";
import {ConfirmModal} from "./ConfirmModal";

/** Removes TinyPKI's copy of the provisioner's key. */
export function ForgetProvisionerButton({provisioner, compact}: { provisioner: StepProvisioner; compact?: boolean }) {
    const {message} = App.useApp();
    const forget = useDeleteProvisioner();
    const [open, setOpen] = useState(false);
    const {name} = provisioner;

    return (
        <>
            {compact ? (
                <Tooltip title="Stop using in TinyPKI">
                    <Button type="text" danger icon={<DisconnectOutlined/>} aria-label={`Stop using ${name}`}
                            onClick={() => setOpen(true)}/>
                </Tooltip>
            ) : (
                <Button danger icon={<DisconnectOutlined/>} onClick={() => setOpen(true)}>Stop using in TinyPKI</Button>
            )}
            <ConfirmModal
                open={open} title={`Stop using ${name} in TinyPKI?`} okText="Stop using" expected={name}
                onClose={() => setOpen(false)}
                onConfirm={async () => {
                    await forget.mutateAsync(name);
                    message.success("TinyPKI no longer uses the provisioner");
                }}
            >
                <Typography.Paragraph>
                    TinyPKI will forget the provisioner's key. The provisioner itself stays in Step CA.
                    {provisioner.allows_sign_in && " Client certificates issued through it will no longer sign in to this panel."}
                </Typography.Paragraph>
                {provisioner.is_own && (
                    <Alert type="warning" showIcon style={{marginBottom: 16}}
                           title="TinyPKI manages Step CA through this provisioner"
                           description="You won't be able to change Step CA's configuration here until TinyPKI's bootstrap runs again."/>
                )}
            </ConfirmModal>
        </>
    );
}
