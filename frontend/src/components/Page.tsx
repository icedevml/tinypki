import {Alert, Button, Flex, Typography} from "antd";
import type {ReactNode} from "react";

interface PageProps {
    title: ReactNode;
    description?: ReactNode;
    actions?: ReactNode;
    children: ReactNode;
}

export const Page = ({title, description, actions, children}: PageProps) => (
    <Flex vertical gap={20}>
        <title>{typeof title === "string" ? `${title} · TinyPKI` : "TinyPKI"}</title>
        <Flex justify="space-between" align="flex-start" gap={16} wrap>
            <div style={{flex: "1 1 320px"}}>
                <Typography.Title level={3} style={{margin: 0}}>{title}</Typography.Title>
                {description && (
                    <Typography.Paragraph type="secondary" style={{margin: "6px 0 0", maxWidth: 760}}>
                        {description}
                    </Typography.Paragraph>
                )}
            </div>
            {actions && <Flex gap={8} wrap>{actions}</Flex>}
        </Flex>
        {children}
    </Flex>
);

export function QueryError({error, onRetry}: { error: Error | null; onRetry?: () => void }) {
    return error && (
        <Alert type="error" showIcon title={error.message}
               action={onRetry && <Button size="small" onClick={onRetry}>Try again</Button>}/>
    );
}
