import {Typography} from "antd";

export const Brand = () => (
    <span style={{display: "inline-flex", alignItems: "center", gap: 10}}>
        <img src="/favicon.svg" alt="" width={28} height={28}/>
        <Typography.Text strong style={{fontSize: 18}}>TinyPKI</Typography.Text>
    </span>
);
