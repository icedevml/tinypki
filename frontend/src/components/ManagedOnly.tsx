import {Alert, Spin} from "antd";
import type {ReactNode} from "react";

import {useStepCA} from "../api/queries";
import {QueryError} from "./Page";

/** Content that needs TinyPKI's access to Step CA's admin API. */
export function ManagedOnly({children}: { children: ReactNode }) {
    const {data, error, isPending, refetch} = useStepCA();

    if (isPending) {
        return <Spin/>;
    }

    if (!data) {
        return <QueryError error={error} onRetry={() => void refetch()}/>;
    }

    return data.managed ? children : <NotManaged/>;
}

export const NotManaged = () => (
    <Alert type="info" showIcon title="TinyPKI doesn't manage this Step CA"
           description="To change Step CA's configuration here, enable remote provisioner management in Step CA and run TinyPKI's bootstrap in the managed mode, as described in the documentation of the attach mode."/>
);
