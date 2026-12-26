import {DeleteOutlined, EditOutlined, PlusOutlined} from "@ant-design/icons";
import {Alert, App, Button, Card, Drawer, Flex, Form, Input, Select, Table, type TableColumnsType, Tooltip, Typography} from "antd";
import {useState} from "react";

import {
    useAccessGroups, useBlueprints, useDeleteAccessGroup, useIdentityProviders, useSaveAccessGroup, useStepProvisioners,
} from "../api/queries";
import type {AccessGroup} from "../api/types";
import {ConfirmModal} from "../components/ConfirmModal";
import {Page, QueryError} from "../components/Page";
import {Empty, Tags} from "../components/Tags";
import {TurnedOffAlerts, useTurnedOff} from "../components/TurnedOff";
import {describeRule, FIELD_ORDER, fromRuleForm, RULE_FIELDS, type RuleField, type RuleForm, toRuleForm} from "../lib/gateway";

interface FormValues {
    name: string;
    rules: RuleForm[];
}

const NEW_RULE: RuleForm = {conditions: [{field: "blueprints", values: []}]};

/** Values to choose from; other fields take any text. */
function useSuggestions(): Partial<Record<RuleField, string[]>> {
    const {data: blueprints} = useBlueprints();
    const {data: providers} = useIdentityProviders();
    const {data: provisioners} = useStepProvisioners();

    return {
        blueprints: blueprints?.map(({name}) => name) ?? [],
        identity_providers: providers?.providers.map(({name}) => name) ?? [],
        provisioners: provisioners?.map(({name}) => name) ?? [],
    };
}

function Conditions({rule, suggestions}: { rule: number; suggestions: Partial<Record<RuleField, string[]>> }) {
    const form = Form.useFormInstance<FormValues>();
    const conditions = Form.useWatch(["rules", rule, "conditions"], form) as RuleForm["conditions"] | undefined;
    const used = conditions?.map((condition) => condition?.field) ?? [];

    return (
        <Form.List name={[rule, "conditions"]}>
            {(fields, {add, remove}) => (
                <Flex vertical gap={8}>
                    {fields.map(({key, name}) => {
                        const field = used[name];
                        const values = field && suggestions[field];

                        return (
                            <Flex key={key} gap={8} align="flex-start">
                                <Form.Item name={[name, "field"]} style={{width: 170, margin: 0}} rules={[{required: true}]}>
                                    <Select aria-label="Condition" popupMatchSelectWidth={false}
                                            onChange={() => form.setFieldValue(["rules", rule, "conditions", name, "values"], [])}
                                            options={FIELD_ORDER.map((value) => ({
                                                value, label: RULE_FIELDS[value].label, disabled: value !== field && used.includes(value),
                                            }))}/>
                                </Form.Item>
                                <Form.Item name={[name, "values"]} style={{flex: 1, minWidth: 0, margin: 0}}
                                           rules={[{required: true, message: "Enter a value"}]}>
                                    <Select mode={values ? "multiple" : "tags"} open={values ? undefined : false} aria-label="Values"
                                            suffixIcon={values ? undefined : null} tokenSeparators={values ? undefined : [","]}
                                            placeholder={field && RULE_FIELDS[field].placeholder}
                                            options={values?.map((value) => ({value, label: value}))}/>
                                </Form.Item>
                                <Button type="text" icon={<DeleteOutlined/>} aria-label="Remove condition"
                                        disabled={fields.length === 1} onClick={() => remove(name)}/>
                            </Flex>
                        );
                    })}
                    {used.length < FIELD_ORDER.length && (
                        <Button type="dashed" size="small" icon={<PlusOutlined/>} style={{alignSelf: "flex-start"}}
                                onClick={() => add({field: FIELD_ORDER.find((o) => !used.includes(o)), values: []})}>
                            And…
                        </Button>
                    )}
                </Flex>
            )}
        </Form.List>
    );
}

function GroupForm({group, onSaved}: { group: AccessGroup | null; onSaved: () => void }) {
    const {message} = App.useApp();
    const save = useSaveAccessGroup();
    const suggestions = useSuggestions();
    const [form] = Form.useForm<FormValues>();
    const rules = Form.useWatch("rules", form);
    const usesSubject = rules?.some((rule) => rule?.conditions?.some(
        (condition) => condition?.field === "organizations" || condition?.field === "organizational_units"));

    const submit = async ({name, rules}: FormValues) => {
        try {
            await save.mutateAsync({name: group?.name ?? name.trim(), isNew: !group, rules: rules.map(fromRuleForm)});
            message.success(group ? "Access group updated" : "Access group created");
            onSaved();
        } catch {
            // shown below the form
        }
    };

    return (
        <Form<FormValues> form={form} layout="vertical" onFinish={submit}
                          initialValues={{name: group?.name, rules: group ? group.rules.map(toRuleForm) : [NEW_RULE]}}>
            <Form.Item name="name" label="Name" rules={[{required: true, whitespace: true}]}
                       extra="Services see it in the header Remote-Groups.">
                <Input disabled={!!group} autoComplete="off"/>
            </Form.Item>
            <Form.Item label="Members" extra="Everybody whose certificate meets at least one of the rules. All conditions of a rule have to be met; any of the values is enough for a condition.">
                <Form.List name="rules">
                    {(fields, {add, remove}) => (
                        <Flex vertical gap={12}>
                            {fields.map(({key, name}, i) => (
                                <Card key={key} size="small" title={i ? "or" : "Rule"} extra={
                                    <Button type="text" size="small" icon={<DeleteOutlined/>} aria-label="Remove rule"
                                            onClick={() => remove(name)}/>
                                }>
                                    <Conditions rule={name} suggestions={suggestions}/>
                                </Card>
                            ))}
                            {!fields.length && <Alert type="info" showIcon title="Without rules, nobody belongs to the group"/>}
                            <Button type="dashed" icon={<PlusOutlined/>} onClick={() => add(NEW_RULE)}>Add rule</Button>
                        </Flex>
                    )}
                </Form.List>
            </Form.Item>
            <Flex vertical gap={16}>
                {usesSubject && (
                    <Alert type="info" showIcon title="Who sets O and OU?"
                           description="In certificates of a provisioner they are the same for everybody, as set in its certificate template. To tell collaborators apart, use blueprints."/>
                )}
                {save.error && <Alert type="error" showIcon title={save.error.message}/>}
                <Button type="primary" htmlType="submit" loading={save.isPending} block>
                    {group ? "Save changes" : "Create group"}
                </Button>
            </Flex>
        </Form>
    );
}

export default function AccessGroups() {
    const {message} = App.useApp();
    const {data, error, isPending, refetch} = useAccessGroups();
    const remove = useDeleteAccessGroup();
    const turnedOff = useTurnedOff().includes("GATEWAY");
    const [editing, setEditing] = useState<{ open: boolean; group: AccessGroup | null }>({open: false, group: null});
    const [deleting, setDeleting] = useState<AccessGroup | null>(null);
    const close = () => setEditing((state) => ({...state, open: false}));

    const columns: TableColumnsType<AccessGroup> = [
        {title: "Name", dataIndex: "name", sorter: (a, b) => a.name.localeCompare(b.name)},
        {
            title: "Members", dataIndex: "rules",
            render: (rules: AccessGroup["rules"]) => rules.length
                ? <Flex vertical>{rules.map((rule, i) => (
                    <span key={i}>
                        {i > 0 && <Typography.Text type="secondary">or </Typography.Text>}{describeRule(rule)}
                    </span>
                ))}</Flex>
                : "Nobody",
        },
        {title: "Services", dataIndex: "services", render: (names: string[]) => names.length ? <Tags values={names}/> : <Empty/>},
        {
            key: "actions", width: 100, fixed: "right",
            render: (_, o) => (
                <Flex>
                    <Tooltip title="Edit">
                        <Button type="text" icon={<EditOutlined/>} aria-label={`Edit ${o.name}`} disabled={turnedOff}
                                onClick={() => setEditing({open: true, group: o})}/>
                    </Tooltip>
                    <Tooltip title={o.services.length ? "Remove it from the services first" : "Delete"}>
                        <Button type="text" danger icon={<DeleteOutlined/>} aria-label={`Delete ${o.name}`}
                                disabled={o.services.length > 0} onClick={() => setDeleting(o)}/>
                    </Tooltip>
                </Flex>
            ),
        },
    ];

    return (
        <Page title="Access groups" description="Groups of collaborators who can use services. Who belongs to one follows from their certificate, so nobody has to be added by hand."
              actions={
                  <Button type="primary" icon={<PlusOutlined/>} disabled={turnedOff}
                          onClick={() => setEditing({open: true, group: null})}>
                      New group
                  </Button>
              }>
            <TurnedOffAlerts features={["GATEWAY"]} consequences="No service can be used, and groups can't be added or changed."/>
            <QueryError error={error} onRetry={() => void refetch()}/>
            <Card styles={{body: {padding: 0}}}>
                <Table size="middle" rowKey="name" columns={columns} dataSource={data} loading={isPending} scroll={{x: 700}}
                       pagination={false} locale={{emptyText: "No access groups."}}/>
            </Card>
            <Drawer open={editing.open} size={600} destroyOnHidden onClose={close}
                    title={editing.group ? `Edit ${editing.group.name}` : "New access group"}>
                <GroupForm group={editing.group} onSaved={close}/>
            </Drawer>
            <ConfirmModal open={!!deleting} title={`Delete access group ${deleting?.name}?`} okText="Delete"
                          expected={deleting?.name ?? ""} onClose={() => setDeleting(null)}
                          onConfirm={async () => {
                              await remove.mutateAsync(deleting!.name);
                              message.success("Access group deleted");
                          }}/>
        </Page>
    );
}
