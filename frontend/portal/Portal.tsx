import {Button, Result} from "antd";
import {Link, Navigate, Route, Routes} from "react-router";

import {MyServices} from "./MyServices";
import Redeem from "./Redeem";

/**
 * The extranet's pages, for collaborators who get certificates and use services. It's built apart from the panel, so that nothing
 * of the panel is served to the Internet.
 */
export const Portal = () => (
    <Routes>
        <Route index element={<MyServices/>}/>
        <Route path="/access" element={<Redeem/>}/>
        {/* its earlier address, in invitations that collaborators have already received */}
        <Route path="/code" element={<Navigate to="/access" replace/>}/>
        <Route path="*" element={
            <Result status="404" title="Page not found" extra={<Link to="/"><Button type="primary">Go to the start page</Button></Link>}/>
        }/>
    </Routes>
);
