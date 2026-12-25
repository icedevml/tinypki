import {Button, Result, Spin} from "antd";
import {lazy, Suspense} from "react";
import {Link, Navigate, Route, Routes} from "react-router";

import {AdminLayout, AdminOnly} from "./components/AdminLayout";

const AccessGroups = lazy(() => import("./pages/AccessGroups"));
const Accounts = lazy(() => import("./pages/Accounts"));
const Admins = lazy(() => import("./pages/Admins"));
const Authorities = lazy(() => import("./pages/Authorities"));
const Blueprints = lazy(() => import("./pages/Blueprints"));
const CertificateDetails = lazy(() => import("./pages/CertificateDetails"));
const Certificates = lazy(() => import("./pages/Certificates"));
const IdentityProviders = lazy(() => import("./pages/IdentityProviders"));
const Invitations = lazy(() => import("./pages/Invitations"));
const NamePolicy = lazy(() => import("./pages/NamePolicy"));
const ProvisionerDetails = lazy(() => import("./pages/ProvisionerDetails"));
const Provisioners = lazy(() => import("./pages/Provisioners"));
const Services = lazy(() => import("./pages/Services"));
const StepAdmins = lazy(() => import("./pages/StepAdmins"));

const NotFound = () => (
    <Result status="404" title="Page not found"
            extra={<Link to="/certificates"><Button type="primary">Go to certificates</Button></Link>}/>
);

export function App() {
    return (
        <Suspense fallback={<Spin fullscreen/>}>
            <Routes>
                <Route element={<AdminLayout/>}>
                    <Route index element={<Navigate to="/certificates" replace/>}/>
                    <Route path="/certificates" element={<Certificates/>}/>
                    <Route path="/certificates/:serialNo" element={<CertificateDetails/>}/>
                    <Route path="/authorities" element={<Authorities/>}/>
                    <Route path="/invitations" element={<Invitations/>}/>
                    <Route path="/accounts" element={<Accounts/>}/>
                    <Route element={<AdminOnly/>}>
                        <Route path="/blueprints" element={<Blueprints/>}/>
                        <Route path="/identity-providers" element={<IdentityProviders/>}/>
                        <Route path="/services" element={<Services/>}/>
                        <Route path="/access-groups" element={<AccessGroups/>}/>
                        <Route path="/provisioners" element={<Provisioners/>}/>
                        <Route path="/provisioners/:name" element={<ProvisionerDetails/>}/>
                        <Route path="/name-policy" element={<NamePolicy/>}/>
                        <Route path="/step-admins" element={<StepAdmins/>}/>
                        <Route path="/admins" element={<Admins/>}/>
                    </Route>
                    <Route path="*" element={<NotFound/>}/>
                </Route>
            </Routes>
        </Suspense>
    );
}
