import {QueryClient, QueryClientProvider} from "@tanstack/react-query";
import {type ReactNode, StrictMode} from "react";
import {createRoot} from "react-dom/client";
import {BrowserRouter} from "react-router";

import {ApiError} from "./api/client";
import "./index.css";
import {ThemeProvider} from "./theme";

const queryClient = new QueryClient({
    defaultOptions: {
        queries: {
            staleTime: 5_000,
            // a refusal won't change by asking again
            retry: (count, error) => count < 2 && !(error instanceof ApiError && error.status >= 400 && error.status < 500),
        },
    },
});

/** What the panel and the portal have in common. */
export const render = (app: ReactNode) => createRoot(document.getElementById("root")!).render(
    <StrictMode>
        <QueryClientProvider client={queryClient}>
            <ThemeProvider>
                <BrowserRouter>{app}</BrowserRouter>
            </ThemeProvider>
        </QueryClientProvider>
    </StrictMode>,
);
