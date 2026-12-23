import {Alert} from "antd";

import {useIndexStatus} from "../api/queries";
import {TimeText} from "./TimeText";

/** Warnings shown when the certificate list may not match Step CA's database. */
export function IndexAlerts() {
    const {data: status} = useIndexStatus();

    if (!status) {
        return null;
    }

    const alerts = [];

    if (status.state === "waiting_for_stepca") {
        alerts.push(
            <Alert key="state" type="warning" showIcon title="Waiting for Step CA to create its database tables"
                   description="Certificates will appear once Step CA has started."/>,
        );
    } else if (status.state === "indexing") {
        alerts.push(
            <Alert key="state" type="info" showIcon title="Indexing certificates from Step CA"
                   description={`${status.indexed_counts.x509_certs ?? 0} of ${status.source_counts.x509_certs ?? "?"} `
                       + "done. The list may be incomplete."}/>,
        );
    } else if (status.stale || status.state !== "healthy") {
        alerts.push(
            <Alert key="state" type="error" showIcon title="The certificate index is not up to date with Step CA"
                   description={<>
                       {status.last_success_at && <div>Last updated <TimeText value={status.last_success_at}/></div>}
                       {status.last_error && <div className="mono">{status.last_error}</div>}
                   </>}/>,
        );
    }

    if (status.failed_rows > 0) {
        alerts.push(
            <Alert key="failed" type="warning" showIcon
                   title={`${status.failed_rows} row(s) from Step CA's database could not be indexed`}
                   description="See the index_error table and TinyPKI's logs."/>,
        );
    }

    return alerts;
}
