import {Alert} from "antd";

import {useMe} from "../api/queries";
import type {Feature} from "../api/types";

const FEATURES: Record<Feature, { title: string; variable: string }> = {
    OIDC: {title: "OpenID Connect providers are turned off", variable: "TINYPKI_DISABLE_OIDC"},
    OAUTH2: {title: "OAuth 2.0 providers are turned off", variable: "TINYPKI_DISABLE_OAUTH"},
    INVITATIONS: {title: "Invitations are turned off", variable: "TINYPKI_DISABLE_INVITATIONS"},
    SELF_SERVICE: {title: "Certificates without an invitation are turned off", variable: "TINYPKI_DISABLE_SELF_SERVICE"},
    GATEWAY: {title: "Services behind the reverse proxy are turned off", variable: "TINYPKI_DISABLE_GATEWAY"},
};

/** Features that this installation has turned off with environment variables; the API refuses everything that uses them. */
export const useTurnedOff = (): Feature[] => useMe().data?.disabled_features ?? [];

/** Whether this installation issues certificates only after a one-time code (TINYPKI_REQUIRE_CODE). */
export const useCodeRequired = () => useMe().data?.code_required ?? false;

/** Says which of the features are turned off, and how to turn them on again. Nothing if none is. */
export function TurnedOffAlerts({features, consequences}: { features: Feature[]; consequences: string }) {
    const turnedOff = useTurnedOff();

    return features.filter((feature) => turnedOff.includes(feature)).map((feature) => (
        <Alert key={feature} type="warning" showIcon title={`${FEATURES[feature].title} in this installation`}
               description={<>
                   {consequences} To change that, remove <code>{FEATURES[feature].variable}</code> from TinyPKI's
                   environment and restart it.
               </>}/>
    ));
}
