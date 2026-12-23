import {DesktopOutlined, MoonOutlined, SunOutlined} from "@ant-design/icons";
import {Segmented} from "antd";

import {type ThemeMode, useThemeMode} from "../theme";

export function ThemeSwitch() {
    const {mode, setMode} = useThemeMode();

    return (
        <Segmented<ThemeMode>
            size="small"
            style={{alignSelf: "flex-start"}}
            aria-label="Color theme"
            value={mode}
            onChange={setMode}
            options={[
                {value: "system", icon: <DesktopOutlined/>, title: "Follow the system"},
                {value: "light", icon: <SunOutlined/>, title: "Light"},
                {value: "dark", icon: <MoonOutlined/>, title: "Dark"},
            ]}
        />
    );
}
