import {Alert, Card, Collapse, Descriptions, Flex, Skeleton, Tag} from "antd";

import {useAuthorities} from "../api/queries";
import type {Authority} from "../api/types";
import {CertificateDownloads, Contents, DESCRIPTIONS_PROPS, Mono} from "../components/CertificateContents";
import {Page, QueryError} from "../components/Page";
import {StatusTag} from "../components/Tags";
import {TimeText} from "../components/TimeText";
import {certificateStatus, certificateTitle, fileName} from "../lib/certificates";

const TYPES = {ROOT: "Root", INTERMEDIATE: "Intermediate"};

function AuthorityCard({cert}: { cert: Authority }) {
    const title = certificateTitle(cert);

    return (
        <Card title={<Flex gap={12} align="center" wrap style={{padding: "8px 0"}}>{title}<Tag>{TYPES[cert.type]}</Tag></Flex>}
              extra={<CertificateDownloads pem={cert.cert_pem} name={fileName(title)}/>}>
            <Flex vertical gap={24}>
                <Descriptions {...DESCRIPTIONS_PROPS} items={[
                    {key: "status", label: "Status", children: <StatusTag status={certificateStatus(cert)}/>},
                    {key: "subject", label: "Subject", children: <Mono>{cert.subject_name}</Mono>},
                    {key: "issuer", label: "Issuer", children: <Mono>{cert.issuer_name}</Mono>},
                    {key: "from", label: "Valid from", children: <TimeText value={cert.time_not_before} seconds/>},
                    {key: "until", label: "Valid until", children: <TimeText value={cert.time_not_after} seconds/>},
                    {key: "serial", label: "Serial number", children: <Mono copyable>{cert.serial_no}</Mono>},
                    {key: "fingerprint", label: "SHA-256 fingerprint", children: <Mono copyable>{cert.fingerprint_sha256}</Mono>},
                ]}/>
                <Collapse size="small" items={[
                    {
                        key: "contents", label: "Public key, extensions and signature",
                        children: cert.details
                            ? <Flex vertical gap={24}><Contents contents={cert.details}/></Flex>
                            : <Alert type="warning" showIcon title="TinyPKI can't read the rest of this certificate"/>,
                    },
                    {key: "pem", label: "PEM", children: <pre className="mono pem">{cert.cert_pem}</pre>},
                ]}/>
            </Flex>
        </Card>
    );
}

export default function Authorities() {
    const {data, error, isPending, refetch} = useAuthorities();

    return (
        <Page title="CA certificates"
              description="Step CA's own certificates. Whoever should trust certificates of this CA needs to have the root installed.">
            <QueryError error={error} onRetry={() => void refetch()}/>
            {isPending && <Skeleton active/>}
            {data?.map((cert) => <AuthorityCard key={`${cert.type}/${cert.fingerprint_sha256}`} cert={cert}/>)}
        </Page>
    );
}
