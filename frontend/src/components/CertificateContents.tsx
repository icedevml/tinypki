import {CopyOutlined, DownloadOutlined} from "@ant-design/icons";
import {App, Button, Descriptions, Flex, Tag, Typography} from "antd";
import type {ReactNode} from "react";

import type {CertificateContents} from "../api/types";
import {pemToDer} from "../lib/certificates";
import {downloadFile} from "../lib/redeem";
import {Empty} from "./Tags";

export const DESCRIPTIONS_PROPS = {
    column: 1,
    bordered: true,
    size: "small" as const,
    styles: {label: {width: 220}, content: {wordBreak: "break-word" as const}},
};

export const Mono = ({children, copyable}: { children: ReactNode; copyable?: boolean }) =>
    <Typography.Text className="mono" copyable={copyable}>{children}</Typography.Text>;

/** Long values as openssl shows them, in short lines, but without line breaks when copied. */
const Hex = ({children}: { children: string }) => (
    <Typography.Text className="mono hex" copyable>{children}</Typography.Text>
);

const HEX = /^[0-9A-F]{2}(:[0-9A-F]{2})+$/;

const nameWithOid = (name: string, oid: string) => (
    <>{name}{name !== oid && <Typography.Text type="secondary"> ({oid})</Typography.Text>}</>
);

export function Contents({contents}: { contents: CertificateContents }) {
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

/** `name` is the name of the file, without an extension. */
export function CertificateDownloads({pem, name}: { pem: string; name: string }) {
    const {message} = App.useApp();

    const copy = async () => {
        await navigator.clipboard.writeText(pem);
        message.success("PEM copied");
    };

    return (
        <Flex gap={8} wrap>
            <Button size="small" icon={<CopyOutlined/>} onClick={copy}>Copy PEM</Button>
            <Button size="small" icon={<DownloadOutlined/>}
                    onClick={() => downloadFile(pem, "application/x-pem-file", `${name}.pem`)}>Download PEM</Button>
            <Button size="small" icon={<DownloadOutlined/>}
                    onClick={() => downloadFile(pemToDer(pem), "application/pkix-cert", `${name}.der`)}>Download DER</Button>
        </Flex>
    );
}
