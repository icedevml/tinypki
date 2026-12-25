import {Alert} from "antd";

import {useMe} from "../api/queries";
import type {Feature} from "../api/types";

const FEATURES: Record<Feature, { title: string; variable: string; offByDefault?: boolean }> = {
    OIDC: {title: "OpenID Connect providers are turned off", variable: "TINYPKI_ENABLE_OIDC", offByDefault: true},
    OAUTH2: {title: "OAuth 2.0 providers are turned off", variable: "TINYPKI_ENABLE_OAUTH", offByDefault: true},
    INVITATIONS: {title: "Invitations are turned off", variable: "TINYPKI_DISABLE_INVITATIONS"},
    SELF_SERVICE: {title: "Certificates without an invitation are turned off", variable: "TINYPKI_DISABLE_SELF_SERVICE"},
    GATEWAY: {title: "Services behind the reverse proxy are turned off", variable: "TINYPKI_DISABLE_GATEWAY"},
};

/** Features that this installation has off, by default or with environment variables; the API refuses everything that uses them. */
export const useTurnedOff = (): Feature[] => useMe().data?.disabled_features ?? [];

/** Whether this installation issues certificates only after a one-time code (TINYPKI_REQUIRE_CODE). */
export const useCodeRequired = () => useMe().data?.code_required ?? false;

/** Says which of the features are turned off, and how to turn them on again. Nothing if none is. */
export function TurnedOffAlerts({features, consequences}: { features: Feature[]; consequences: string }) {
    const turnedOff = useTurnedOff();

    return features.filter((feature) => turnedOff.includes(feature)).map((feature) => {
        const {title, variable, offByDefault} = FEATURES[feature];

        return (
            <Alert key={feature} type={offByDefault ? "info" : "warning"} showIcon title={`${title} in this installation`}
                   description={<>
                       {consequences} To change that, {offByDefault
                           ? <>set <code>{variable}=true</code> in</>
                           : <>remove <code>{variable}</code> from</>} TinyPKI's environment and restart it.
                   </>}/>
        );
    });
}
