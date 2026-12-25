import {ArrowLeftOutlined, CopyOutlined, DownloadOutlined, StopOutlined} from "@ant-design/icons";
import {Alert, App, Button, Card, Descriptions, Flex, Form, Select, Skeleton, Tag, Typography} from "antd";
import {type ReactNode, useState} from "react";
import {Link, useParams} from "react-router";

import {useCertificate, useMe, useRevokeCertificate} from "../api/queries";
import type {Certificate, CertificateContents, CertificateDetails as Details} from "../api/types";
import {ConfirmModal} from "../components/ConfirmModal";
import {Page, QueryError} from "../components/Page";
import {ServiceAccessCard} from "../components/ServiceAccess";
import {Empty, StatusTag, Tags} from "../components/Tags";
import {TimeText} from "../components/TimeText";
import {certificateStatus, certificateTitle, flatten} from "../lib/certificates";
import {downloadFile} from "../lib/redeem";

// RFC 5280 reasons accepted by the API
const REASONS = [
    {value: "unused", label: "Unspecified"},
    {value: "keyCompromise", label: "Key compromise"},
    {value: "cACompromise", label: "CA compromise"},
    {value: "affiliationChanged", label: "Affiliation changed"},
    {value: "superseded", label: "Superseded"},
    {value: "cessationOfOperation", label: "Cessation of operation"},
    {value: "certificateHold", label: "Certificate hold"},
    {value: "privilegeWithdrawn", label: "Privilege withdrawn"},
    {value: "aACompromise", label: "AA compromise"},
];

const DESCRIPTIONS_PROPS = {
    column: 1,
    bordered: true,
    size: "small" as const,
    styles: {label: {width: 220}, content: {wordBreak: "break-word" as const}},
};

const Mono = ({children, copyable}: { children: ReactNode; copyable?: boolean }) =>
    <Typography.Text className="mono" copyable={copyable}>{children}</Typography.Text>;

function RevokeModal({cert, open, onClose}: { cert: Certificate; open: boolean; onClose: () => void }) {
    const {message} = App.useApp();
    const revoke = useRevokeCertificate();
    const [reason, setReason] = useState(REASONS[0].value);

    return (
        <ConfirmModal
            open={open}
            title={`Revoke the certificate of ${certificateTitle(cert)}?`}
            okText="Revoke"
            expected={cert.serial_no}
            onClose={onClose}
            onConfirm={async () => {
                await revoke.mutateAsync({serial_no: cert.serial_no, reason});
                message.success("Certificate revoked");
            }}
        >
            <Typography.Paragraph>
                Revocation can't be undone. Services learn about it from the certificate revocation list.
            </Typography.Paragraph>
            <Form.Item label="Reason" htmlFor="revocation-reason">
                <Select id="revocation-reason" value={reason} onChange={setReason} options={REASONS}/>
            </Form.Item>
        </ConfirmModal>
    );
}

/** Long values as openssl shows them, in short lines, but without line breaks when copied. */
const Hex = ({children}: { children: string }) => (
    <Typography.Text className="mono hex" copyable>{children}</Typography.Text>
);

const HEX = /^[0-9A-F]{2}(:[0-9A-F]{2})+$/;

const nameWithOid = (name: string, oid: string) => (
    <>{name}{name !== oid && <Typography.Text type="secondary"> ({oid})</Typography.Text>}</>
);

function Contents({contents}: { contents: CertificateContents }) {
    const {public_key: key, signature_algorithm: algorithm} = contents;

    return (
        <>
            <Descriptions {...DESCRIPTIONS_PROPS} title="Public key" items={[
                {key: "alg", label: "Algorithm", children: nameWithOid(key.algorithm, key.oid)},
                ...(key.size ? [{key: "size", label: "Size", children: `${key.size} bits`}] : []),
                ...key.parameters.map(({name, value}) => (
                    {key: name, label: name, children: HEX.test(value) ? <Hex>{value}</Hex> : <Mono>{value}</Mono>}
                )),
            ]}/>
            <Descriptions {...DESCRIPTIONS_PROPS} title="Extensions" items={contents.extensions.length
                ? contents.extensions.map((o, i) => ({
                    key: i,
                    label: (
                        <Flex vertical gap={4} align="flex-start">
                            {o.name}
                            {o.name !== o.oid && <Typography.Text type="secondary" className="mono">{o.oid}</Typography.Text>}
                            {o.critical && <Tag color="warning">Critical</Tag>}
                        </Flex>
                    ),
                    children: o.value.length
                        ? <Flex vertical>{o.value.map((line, n) => (
                            HEX.test(line) ? <Hex key={n}>{line}</Hex> : <Mono key={n}>{line}</Mono>
                        ))}</Flex>
                        : <Empty/>,
                }))
                : [{key: "none", label: "None", children: <Empty/>}]}/>
            <Descriptions {...DESCRIPTIONS_PROPS} title="Signature" items={[
                {key: "alg", label: "Algorithm", children: nameWithOid(algorithm.name, algorithm.oid)},
                ...algorithm.parameters.map((line) => {
                    const [label, value] = line.split(": ", 2);
                    return {key: label, label, children: <Mono>{value}</Mono>};
                }),
                {key: "value", label: "Value", children: <Hex>{contents.signature}</Hex>},
            ]}/>
        </>
    );
}

function Sections({cert}: { cert: Details }) {
    const {message} = App.useApp();
    const {data: me} = useMe();
    const {revocation} = cert;

    const copyPem = async () => {
        await navigator.clipboard.writeText(cert.cert_pem);
        message.success("PEM copied");
    };

    return (
        <>
            {revocation && (
                <Alert type="error" showIcon title={<>Revoked on <TimeText value={revocation.revoked_at} seconds/></>}
                       description={`Reason: ${revocation.reason || "not given"} (${revocation.reason_code})`}/>
            )}
            <Card title="Certificate">
                <Flex vertical gap={24}>
                    <Descriptions {...DESCRIPTIONS_PROPS} items={[
                        {key: "status", label: "Status", children: <StatusTag status={certificateStatus(cert)}/>},
                        {key: "subject", label: "Subject", children: cert.subject_name ? <Mono>{cert.subject_name}</Mono> : <Empty/>},
                        {key: "sans", label: "Alternative names", children: <Tags values={cert.subject_alt_names}/>},
                        {key: "issuer", label: "Issuer", children: <Mono>{cert.issuer_name}</Mono>},
                        {key: "from", label: "Valid from", children: <TimeText value={cert.time_not_before} seconds/>},
                        {key: "until", label: "Valid until", children: <TimeText value={cert.time_not_after} seconds/>},
                        {key: "provisioner", label: "Provisioner", children: cert.provisioner_name ?? <Empty/>},
                        ...(cert.details ? [{key: "version", label: "Version", children: cert.details.version}] : []),
                        {key: "serial", label: "Serial number", children: <Mono copyable>{cert.serial_no}</Mono>},
                        ...(cert.details ? [{
                            key: "serial_hex", label: "Serial number (hex)", children: <Mono copyable>{cert.details.serial_hex}</Mono>,
                        }] : []),
                        {
                            key: "fingerprint", label: "SHA-256 fingerprint",
                            children: <Mono copyable>{cert.fingerprint_sha256}</Mono>,
                        },
                    ]}/>
                    {cert.details
                        ? <Contents contents={cert.details}/>
                        : <Alert type="warning" showIcon title="TinyPKI can't read the rest of this certificate"/>}
                </Flex>
            </Card>
            {me?.role === "ADMIN" && (
                <ServiceAccessCard serialNo={cert.serial_no}
                                   valid={certificateStatus(cert).text === "Valid"}/>
            )}
            {revocation && (
                <Card title="Revocation">
                    <Descriptions {...DESCRIPTIONS_PROPS} items={[
                        {key: "at", label: "Revoked at", children: <TimeText value={revocation.revoked_at} seconds/>},
                        {key: "reason", label: "Reason", children: `${revocation.reason || "—"} (${revocation.reason_code})`},
                        {key: "expires", label: "Expires at", children: <TimeText value={revocation.expires_at} seconds/>},
                        {key: "provisioner", label: "Provisioner ID", children: <Mono>{revocation.provisioner_id}</Mono>},
                        {key: "token", label: "Token ID", children: <Mono>{revocation.token_id}</Mono>},
                        {key: "mtls", label: "Requested with mTLS", children: revocation.mtls ? "Yes" : "No"},
                        {key: "acme", label: "Requested with ACME", children: revocation.acme ? "Yes" : "No"},
                    ]}/>
                </Card>
            )}
            {cert.issuance_data && (
                <Card title="Issuance data">
                    <Descriptions {...DESCRIPTIONS_PROPS} items={flatten(cert.issuance_data).map(([key, value]) => (
                        {key, label: key, children: <Mono>{value}</Mono>}
                    ))}/>
                </Card>
            )}
            <Card title="PEM" extra={
                <Flex gap={8}>
                    <Button size="small" icon={<CopyOutlined/>} onClick={copyPem}>Copy</Button>
                    <Button size="small" icon={<DownloadOutlined/>}
                            onClick={() => downloadFile(cert.cert_pem, "application/x-pem-file", `${cert.serial_no}.pem`)}>
                        Download
                    </Button>
                </Flex>
            }>
                <pre className="mono pem">{cert.cert_pem}</pre>
            </Card>
        </>
    );
}

export default function CertificateDetails() {
    const {serialNo = ""} = useParams();
    const {data: cert, error, refetch} = useCertificate(serialNo);
    const [revoking, setRevoking] = useState(false);

    return (
        <Flex vertical gap={12}>
            <Link to="/certificates"><ArrowLeftOutlined/> Certificates</Link>
            <Page
                title={cert ? certificateTitle(cert) : "Certificate"}
                actions={cert && !cert.revocation && (
                    <Button danger icon={<StopOutlined/>} onClick={() => setRevoking(true)}>Revoke</Button>
                )}
            >
                <QueryError error={error} onRetry={() => void refetch()}/>
                {cert ? <Sections cert={cert}/> : !error && <Skeleton active/>}
                {cert && <RevokeModal cert={cert} open={revoking} onClose={() => setRevoking(false)}/>}
            </Page>
        </Flex>
    );
}
