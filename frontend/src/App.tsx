import {Button, Result, Spin} from "antd";
import {lazy, Suspense} from "react";
import {Link, Navigate, Route, Routes} from "react-router";

import {AdminLayout} from "./components/AdminLayout";

const Admins = lazy(() => import("./pages/Admins"));
const Blueprints = lazy(() => import("./pages/Blueprints"));
const CertificateDetails = lazy(() => import("./pages/CertificateDetails"));
const Certificates = lazy(() => import("./pages/Certificates"));
const Invitations = lazy(() => import("./pages/Invitations"));
const Provisioners = lazy(() => import("./pages/Provisioners"));
const Redeem = lazy(() => import("./pages/Redeem"));

const NotFound = () => (
    <Result status="404" title="Page not found"
            extra={<Link to="/certificates"><Button type="primary">Go to certificates</Button></Link>}/>
);

export function App() {
    return (
        <Suspense fallback={<Spin fullscreen/>}>
            <Routes>
                {/* the only page available without a client certificate */}
                <Route path="/code" element={<Redeem/>}/>
                <Route element={<AdminLayout/>}>
                    <Route index element={<Navigate to="/certificates" replace/>}/>
                    <Route path="/certificates" element={<Certificates/>}/>
                    <Route path="/certificates/:serialNo" element={<CertificateDetails/>}/>
                    <Route path="/invitations" element={<Invitations/>}/>
                    <Route path="/blueprints" element={<Blueprints/>}/>
                    <Route path="/provisioners" element={<Provisioners/>}/>
                    <Route path="/admins" element={<Admins/>}/>
                    <Route path="*" element={<NotFound/>}/>
                </Route>
            </Routes>
        </Suspense>
    );
}
