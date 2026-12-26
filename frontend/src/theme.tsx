import {App as AntApp, ConfigProvider, theme as antTheme, type ThemeConfig} from "antd";
import {createContext, type ReactNode, useContext, useEffect, useMemo, useState} from "react";

import {recall, remember} from "./lib/storage";

export type ThemeMode = "system" | "light" | "dark";

const STORAGE_KEY = "tinypki-theme";
const darkQuery = window.matchMedia("(prefers-color-scheme: dark)");

const ThemeContext = createContext<{ mode: ThemeMode; setMode: (mode: ThemeMode) => void }>({
    mode: "system",
    setMode: () => undefined,
});

export const useThemeMode = () => useContext(ThemeContext);

function storedMode(): ThemeMode {
    const value = recall(STORAGE_KEY);
    return value === "light" || value === "dark" ? value : "system";
}

export function ThemeProvider({children}: { children: ReactNode }) {
    const [mode, setMode] = useState(storedMode);
    const [systemDark, setSystemDark] = useState(darkQuery.matches);

    useEffect(() => {
        const update = () => setSystemDark(darkQuery.matches);
        darkQuery.addEventListener("change", update);
        return () => darkQuery.removeEventListener("change", update);
    }, []);

    const dark = mode === "dark" || (mode === "system" && systemDark);

    useEffect(() => {
        remember(STORAGE_KEY, mode);
        document.documentElement.style.colorScheme = dark ? "dark" : "light";
    }, [mode, dark]);

    const config = useMemo<ThemeConfig>(() => ({
        algorithm: dark ? antTheme.darkAlgorithm : antTheme.defaultAlgorithm,
        token: {
            colorPrimary: dark ? "#14a89a" : "#0f766e",
            colorLink: dark ? "#3ddbc9" : "#0f766e",
            colorInfo: dark ? "#3b82c4" : "#2563a8",
            borderRadius: 6,
        },
        components: {
            Menu: dark ? {} : {itemSelectedBg: "#e0f0ee"},
            Layout: dark
                ? {siderBg: "#141414", bodyBg: "#0c0c0c", triggerBg: "#1f1f1f"}
                : {siderBg: "#ffffff", bodyBg: "#f5f7f7", triggerBg: "#e6eceb", triggerColor: "#1f2937"},
        },
    }), [dark]);

    const context = useMemo(() => ({mode, setMode}), [mode]);

    return (
        <ThemeContext value={context}>
            <ConfigProvider theme={config}>
                <AntApp style={{height: "100%"}}>{children}</AntApp>
            </ConfigProvider>
        </ThemeContext>
    );
}
