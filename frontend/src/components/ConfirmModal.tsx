import {Alert, Form, Input, Modal, Typography} from "antd";
import {type ReactNode, useState} from "react";

interface ConfirmModalProps {
    open: boolean;
    title: string;
    okText: string;
    /** What the user has to type to confirm. */
    expected: string;
    children?: ReactNode;
    /** false: what is being confirmed hasn't been loaded yet. */
    ready?: boolean;
    onConfirm: () => Promise<unknown>;
    onClose: () => void;
}

/** Confirmation of a destructive action by typing the name of the object. */
export function ConfirmModal({open, onClose, ...props}: ConfirmModalProps) {
    const [busy, setBusy] = useState(false);

    // the body is remounted for every opening, so that nothing typed before is left
    return open && <ConfirmModalBody {...props} onClose={onClose} busy={busy} setBusy={setBusy}/>;
}

function ConfirmModalBody({title, okText, expected, children, ready = true, onConfirm, onClose, busy, setBusy}:
    Omit<ConfirmModalProps, "open"> & { busy: boolean; setBusy: (busy: boolean) => void }) {
    const [typed, setTyped] = useState("");
    const [error, setError] = useState<Error | null>(null);
    const matches = ready && typed.trim() === expected;

    const confirm = async () => {
        if (!matches || busy) {
            return;
        }

        setBusy(true);
        setError(null);

        try {
            await onConfirm();
            onClose();
        } catch (e) {
            setError(e as Error);
        } finally {
            setBusy(false);
        }
    };

    return (
        <Modal open title={title} okText={okText} onOk={confirm} onCancel={onClose} confirmLoading={busy}
               okButtonProps={{danger: true, disabled: !matches}} cancelButtonProps={{disabled: busy}}>
            <Form layout="vertical" onFinish={confirm}>
                {children}
                <Form.Item label={
                    <span>Type <Typography.Text code copyable style={{wordBreak: "break-all"}}>{expected}</Typography.Text> to
                        confirm</span>
                }>
                    <Input value={typed} onChange={(e) => setTyped(e.target.value)} autoComplete="off" autoFocus
                           aria-label="Confirmation"/>
                </Form.Item>
                {error && <Alert type="error" showIcon title={error.message}/>}
            </Form>
        </Modal>
    );
}
