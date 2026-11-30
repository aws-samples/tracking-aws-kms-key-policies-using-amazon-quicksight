# Data Protection Insights for AWS KMS

[![License: MIT-0](https://img.shields.io/badge/license-MIT--0-blue.svg)](LICENSE)
[![AWS KMS](https://img.shields.io/badge/AWS-KMS-FF9900.svg)](https://aws.amazon.com/kms/)
[![AWS Quick Sight](https://img.shields.io/badge/AWS-Quick%20Sight-FF9900.svg)](https://aws.amazon.com/quick/quicksight/)
[![Deploy with AWS SAM](https://img.shields.io/badge/deploy-AWS%20SAM-FF9900.svg)](https://docs.aws.amazon.com/serverless-application-model/)
[![Python 3.12](https://img.shields.io/badge/python-3.12-3776AB.svg)](https://www.python.org/downloads/)
[![Multi-account](https://img.shields.io/badge/scope-multi--account%20%7C%20multi--Region-232F3E.svg)](#how-it-works)

Data Protection Insights collects the AWS KMS keys, key policies, grants, rotation history and last-used information from every account and Region you choose, and shows them in one dashboard in AWS Quick Sight (formerly Amazon QuickSight). It is for security, platform and cloud governance teams who need to answer one question across an organization: **which keys are active, and which are ready to retire?**

![KMS key insights architecture](images/kms-insights-architecture.png)

## Contents

- [How it works](#how-it-works)
- [What you get](#what-you-get)
- [Prerequisites](#prerequisites)
- [Deploy](#deploy)
- [After you deploy](#after-you-deploy)
- [How key usage is determined](#how-key-usage-is-determined)
- [Data collected](#data-collected)
- [Lake Formation setup](#lake-formation-setup)
- [Parameters](#parameters)
- [Updating the dashboard after you change the analysis](#updating-the-dashboard-after-you-change-the-analysis)
- [Troubleshooting](#troubleshooting)
- [What's changed from v1](#whats-changed-from-v1)
- [Clean up](#clean-up)
- [Security](#security)
- [License](#license)

## How it works

1. An **Amazon EventBridge** schedule starts an **AWS Step Functions** state machine in the KMS Governance account every day at 00:00 UTC.
2. The state machine calls a **list-accounts Lambda**, then runs a **Map** over every account and Region it returns. Each iteration invokes the **generate-kms-insights Lambda**.
3. That Lambda assumes a read-only **IAM role** in the member account. The role is deployed to all member accounts by an **AWS CloudFormation StackSet**. The Lambda calls the KMS APIs `ListKeys`, `ListAliases`, `DescribeKey`, `ListKeyPolicies`, `GetKeyPolicy`, `ListResourceTags`, `ListGrants`, `GetKeyRotationStatus`, `ListKeyRotations`, `GetKeyLastUsage` and `DescribeCustomKeyStores`.
4. The Lambda writes gzip JSON to an **Amazon S3** data lake, partitioned by date.
5. **AWS Glue Data Catalog** tables use Amazon Athena partition projection (no crawler). **Amazon Athena** views sit over the tables.
6. **Quick Sight** SPICE datasets import from Athena on a daily schedule. The state machine also refreshes them after each collection run. The datasets feed a published dashboard.

The solution has two kinds of account:

- **KMS Governance account**: hosts the Step Functions state machine, Lambda functions, S3 storage and Quick Sight. A dedicated account is recommended.
- **Member accounts**: the accounts that hold the keys. Each one gets only an IAM role that lets the collector Lambda read KMS metadata.

## What you get

The deployment creates a Quick Sight analysis and a published, read-only dashboard, both named **Data Protection Insights**. The dashboard has four tabs and opens on **Key Summary (Workshop)**.

| Tab | What it answers |
| --- | --- |
| **Key Summary (Workshop)** | How many keys exist, how many are customer managed, imported, pending deletion or unreadable, how recently keys were used and by which operation, which keys have automatic rotation off, and a full key inventory with a key policy statement pivot. |
| **KMS dashboard** | Key breakdowns by specification, usage type, origin, state, account and Region, plus the key policy statements and the **KMS key grants** table, sankey and top-10 treemaps. |
| **KMS CMK Access** | Which customer managed keys do or do not contain a principal you enter, and which keys grant a principal the actions you pick. |
| **Deletion Risk** | Active keys whose key policy permits deletion (including through `kms:*` wildcards), keys with a deletion Deny guardrail, keys already pending deletion, and how deletion is granted. |

> [!NOTE]
> Nobody except the Quick Sight user you pass as `pQuickSightUserNameArn` can open the analysis or dashboard until you share the dashboard. See [After you deploy](#after-you-deploy).

## Prerequisites

- An **AWS account for the KMS Governance account**, subscribed to **AWS Quick** with **Quick Sight Enterprise edition**. See [Signing up for AWS Quick](https://docs.aws.amazon.com/quicksight/latest/user/signing-up.html).
- The **member accounts** whose keys you want to monitor.
- For `org` deployments: **AWS Organizations**, plus access to the management account or a [delegated administrator account](https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/stacksets-orgs-delegated-admin.html) for CloudFormation StackSets.
- The [AWS CLI](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html) v2, configured with credentials for the Governance account.
- The [AWS SAM CLI](https://docs.aws.amazon.com/serverless-application-model/latest/developerguide/install-sam-cli.html), and Python 3.12 on your path (or build with `sam build --use-container`).
- Git, to clone this repository.
- If the Governance account uses AWS Lake Formation, read [Lake Formation setup](#lake-formation-setup) first.

## Deploy

### 1. Deploy the KMS Governance account stack

Run this in the Governance account. `sam deploy --guided` prompts for each parameter and saves your answers to `samconfig.toml`.

```bash
sam build && sam deploy --guided --capabilities CAPABILITY_NAMED_IAM CAPABILITY_IAM CAPABILITY_AUTO_EXPAND
```

Choose `DeploymentType` to say which accounts to scan:

| `DeploymentType` | Scans |
| --- | --- |
| `org` | Every account in the AWS Organization. |
| `local` | Only the account you deploy into. |
| `111111111111,222222222222` | The listed 12-digit account IDs. A list needs at least two IDs. |

You can also pass values on the command line, for example `--parameter-overrides DeploymentType=local`. To deploy the data collection without Quick Sight, add `DeployKMSAnalytics=n`. All parameters are described under [Parameters](#parameters).

To keep your answers in a file you control, copy `samconfig.toml.sample` to `samconfig.toml`, replace the `<YOUR_...>` placeholders, and run:

```bash
make deploy
```

`make deploy` prints the target stack, Region and Quick Sight account, refuses to run while placeholders remain, and keeps the dashboard in step with the analysis (see [Updating the dashboard after you change the analysis](#updating-the-dashboard-after-you-change-the-analysis)).

> [!IMPORTANT]
> When you deploy again, pass your parameters again. `pLakeFormationEnabled` and `pResolveAccountNames` default to `n`. If you set either to `y` and a later `sam deploy` omits it, CloudFormation reverts it. That removes the Lake Formation grants Quick Sight needs, or the friendly account names. Keeping your values in `samconfig.toml` avoids this. To see what is live:
>
> ```bash
> aws cloudformation describe-stacks --stack-name KMSGovernance \
>   --query 'Stacks[0].Parameters' --output table
> ```

### 2. Deploy the member account role with a StackSet

Create a [CloudFormation StackSet](https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/what-is-cfnstacksets.html) from `member-stack-set/member-account-kmsread-role.yaml`. Create it in the AWS Organizations management account, or in a [delegated administrator account](https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/stacksets-orgs-delegated-admin.html). Deploy it to every member account and to the Governance account itself if that account holds keys you want to scan. The role is named, so the StackSet needs the `CAPABILITY_NAMED_IAM` capability.

| Parameter | Default | Purpose |
| --- | --- | --- |
| `KMSGovernanceAccountId` | none (required) | The 12-digit ID of the KMS Governance account. |
| `IAMRoleName` | `kms-insights-app-xa-reader` | Name of the reader role. The collector Lambda looks for this exact name, so do not change it. |
| `KMSGovernanceLambdaRoleName` | `kms-insights/kms-insights-LambdaRoleListGetKMSdata` | Path and name of the collector Lambda's execution role, the only principal allowed to assume the reader role. |

The reader role can call `kms:ListKeys`, `kms:ListAliases` and `kms:DescribeCustomKeyStores` on all resources. On KMS keys it can call `kms:ListKeyPolicies`, `kms:GetKeyPolicy`, `kms:ListResourceTags`, `kms:DescribeKey`, `kms:ListGrants`, `kms:GetKeyRotationStatus`, `kms:ListKeyRotations` and `kms:GetKeyLastUsage`. These are IAM permissions only. A key's own key policy must also allow the role, normally through the statement that enables IAM policies. Keys that do not are reported as `No Access` or `Listed only` (see [Troubleshooting](#troubleshooting)).

## After you deploy

1. **Check the stacks.** The root stack (`KMSGovernance` in the sample config) creates two nested stacks, `KMSDataCollector` and `KMSAnalytics`. Confirm the StackSet shows `SUCCEEDED` in your member accounts.
2. **Run the first collection.** It runs daily on its own. To populate the dashboard now, open Step Functions in the Governance account, select the `kms-insights-collector-state-machine` state machine, and choose **Start execution**.
3. **Wait for the SPICE refresh.** A new deployment creates empty SPICE datasets. A run started from Step Functions refreshes both datasets when the collection finishes. A scheduled refresh also runs daily at `pSpiceRefreshHour` (02:00 UTC by default).

   > [!IMPORTANT]
   > The dashboard shows data only after a SPICE refresh, not when the collector finishes writing to S3. Runs started from Step Functions trigger the refresh for you. If you invoke the collector Lambda directly, refresh the datasets yourself:
   >
   > ```bash
   > aws quicksight create-ingestion --aws-account-id <account-id> \
   >   --data-set-id kms-insights-data-set-<account-id> \
   >   --ingestion-id manual-$(date -u +%Y%m%dT%H%M%SZ)
   > aws quicksight create-ingestion --aws-account-id <account-id> \
   >   --data-set-id kms-grants-data-set-<account-id> \
   >   --ingestion-id manual-grants-$(date -u +%Y%m%dT%H%M%SZ)
   > ```

4. **Open the dashboard.** The analysis and dashboard are both named **Data Protection Insights**. Their URLs are stack outputs (`QuickSightAnalysisUrl`, `QuickSightDashboardUrl`, `QuickSightDashboardArn`) on the nested analytics stack. Find that stack's name with `aws cloudformation list-stack-resources --stack-name KMSGovernance`, then:

   ```bash
   aws cloudformation describe-stacks --stack-name <analytics-nested-stack-name> \
     --query 'Stacks[0].Outputs' --output table
   ```

5. **Share the dashboard, not the analysis.** The analysis (`kms_insights_analysis`) is for authors who edit visuals. The dashboard (`kms_insights_dashboard`) is read-only, and readers do not need author licenses. Share it from the Quick Sight console or with `aws quicksight update-dashboard-permissions`.

To follow the collector's progress, check the Step Functions execution history and the Lambda log groups in CloudWatch Logs. Set `pLambdaLogLevel=DEBUG` or `pStateMachineLogLevel=ALL` while diagnosing a problem.

## How key usage is determined

Usage comes from the AWS KMS [`GetKeyLastUsage`](https://docs.aws.amazon.com/kms/latest/APIReference/API_GetKeyLastUsage.html) API. The solution does not read or require CloudTrail. KMS records the last successful cryptographic operation for each key, and only a defined set of operations is tracked. Administrative and read-only calls are not. AWS documents the exact list, the one-hour recording delay and the other limits in [Determine past usage of a KMS key](https://docs.aws.amazon.com/kms/latest/developerguide/monitoring-keys-determining-usage.html).

The `lastusedstatus` column holds one of three values:

| Status | Meaning |
| --- | --- |
| **Used** | KMS has a recorded cryptographic operation for the key. The dashboard shows the date and operation of the last use. |
| **Not Used** | The call succeeded and KMS has no recorded operation since the key's tracking start date. |
| **No Access** | The call failed, normally because the key policy or the reader role does not allow `kms:GetKeyLastUsage`. Usage cannot be determined for that key. |

> [!CAUTION]
> **Not Used** means "no recorded use since tracking began", not "never used". It does not cover use before the tracking start date, and it cannot see use outside KMS API calls, such as a data key used locally. For older activity, check historical CloudTrail logs. Before you delete a key, follow the AWS guidance: disable the key first and watch CloudTrail for `DisabledException` entries, which show something still trying to use it. Do not delete a key on this report alone.

The Athena last-used table also stores the CloudTrail event ID that `GetKeyLastUsage` returns (`cloudtraileventid`), so you can look up the matching event.

## Data collected

<details>
<summary>Key usage, rotation, Multi-Region and custom key store data</summary>

**Key rotation.** Two APIs supply different information:

- `GetKeyRotationStatus` gives the rotation **setting**: `keyrotationenabled`, `rotationperiodindays` and `nextkeyrotation`. It says whether automatic rotation is on, not whether anything has rotated.
- [`ListKeyRotations`](https://docs.aws.amazon.com/kms/latest/APIReference/API_ListKeyRotations.html) gives the rotation **history**, with one entry per rotation (`AUTOMATIC` or `ON_DEMAND`). The collector reduces it to `rotationcount`, `automaticrotationcount`, `ondemandrotationcount`, `firstrotationdate`, `lastrotationdate`, `lastrotationtype`, `currentkeymaterialid` and `rotationdates`.
- A key can have rotation enabled and no rotations yet, because the first one happens after a full rotation period. The original key material is not a rotation.
- `rotationhistorystatus` explains missing history: `Never Rotated`, `Not Supported` (imported key material, custom key stores and asymmetric keys) or `No Access`.

**Key metadata from [`DescribeKey`](https://docs.aws.amazon.com/kms/latest/APIReference/API_DescribeKey.html).** Multi-Region layout (`multiregion`, `multiregionkeytype`, `multiregionprimaryarn`, `multiregionprimaryregion`, `multiregionreplicacount`, `multiregionreplicaregions`), imported key material expiry (`validto`, `expirationmodel`), and the supported algorithm lists (`encryptionalgorithms`, `signingalgorithms`, `macalgorithms`, `keyagreementalgorithms`).

- A Multi-Region primary key cannot be deleted while replicas exist, so check `multiregionkeytype` and `multiregionreplicacount` first. A Multi-Region key shares one key ID across Regions, so the same `keyid` appears once per Region. Primary and replica keys record last usage independently.
- `pendingdeletionwindowindays` is filled only when the key state is `PendingReplicaDeletion`. For other keys scheduled for deletion, see `deletiondate`.

**Custom key stores.** `kms:DescribeCustomKeyStores` is account-scoped, so it sits in the reader role's `Resource: "*"` statement. It supplies `customkeystoreid`, `customkeystorename`, `customkeystoretype` (`AWS_CLOUDHSM` or `EXTERNAL_KEY_STORE`), `customkeystoreconnectionstate`, `cloudhsmclusterid` and `xkskeyid`. Keys in a custom key store do not support automatic rotation and have different deletion behavior.

**Grants.** `ListGrants` supplies the grants dataset: key ID, grant ID, name, creation date, grantee principal, issuing account and allowed operations.

**Readability.** `readstatus` is `Readable` when the collector could read the key's policy and metadata, and `Listed only` when it could not. Listed-only keys are still counted so your totals stay complete.

**SPICE datasets.** `kms-insights-data-set` (59 columns, from the Athena view `view_kms_insights_data`) and `kms-grants-data-set` (8 columns, from `view_kms_grants_data`) use SPICE and refresh daily. SPICE keeps dashboard interactions fast: each visual reads from memory instead of running its own Athena query, and the data only changes once a day.

</details>

## Lake Formation setup

<details>
<summary>Only needed if the Governance account uses AWS Lake Formation for the Glue Data Catalog</summary>

**Permissions for the deploying principal.** IAM `AdministratorAccess` is not enough on its own, because Lake Formation permissions are a separate layer. Before you run `sam deploy`, make sure the deploying principal is one of:

- a **Lake Formation administrator** in the Governance account,
- granted `CREATE_TABLE`, `ALTER` and `DESCRIBE` (or `Super`) on `kms_insights_database` and its tables, or
- the original creator of those resources.

If this is missing, `sam deploy` fails and rolls back with `Insufficient Lake Formation permission(s): Required Alter on kms_keys_table` (or `view_kms_insights_data`). Grant the permission and deploy again.

**Runtime grants for Quick Sight.** In a Lake Formation account, Quick Sight also needs read access at run time, or the dashboard fails with *You don't have sufficient AWS Lake Formation permissions to run this query.* Lake Formation checks the **Quick Sight user** (`pQuickSightUserNameArn`) as well as the Athena data source role, so both need grants. Deploy with `pLakeFormationEnabled=y` and the analytics stack creates `AWS::LakeFormation::PrincipalPermissions` that give the Quick Sight user and the `aws-quicksight-data-source-role` role `DESCRIBE` on the database and `SELECT` and `DESCRIBE` on all its tables and views. Leave it `n` (the default) in accounts that do not use Lake Formation. Because the grants are part of the stack, they are recreated if the Glue tables are ever replaced.

</details>

## Parameters

<details>
<summary>Parameters of the root stack (template.yml)</summary>

| Parameter | Default | Purpose |
| --- | --- | --- |
| `DeploymentType` | none (required) | `org`, `local`, or a comma-separated list of at least two 12-digit account IDs. |
| `DeployKMSAnalytics` | `y` | Deploy the analytics stack (Glue tables and views, Athena, Quick Sight). Set `n` to collect data only. |
| `pQuickSightUserNameArn` | none (required) | ARN of the Quick Sight user that owns the analysis and dashboard. Also receives Lake Formation grants when `pLakeFormationEnabled=y`. |
| `pRegionsToScan` | `us-east-1` | Comma-separated Regions to scan, with no spaces, for example `us-east-1,eu-west-1,eu-west-2`. |
| `pS3BucketPrefix` | `kms-insights` | Prefix for the data, Athena query and log buckets. |
| `pDataRetentionInDays` | `730` | Days of collected history kept in the data bucket (1 to 3653). This bounds how far back every tab can look. Lowering it permanently expires older data, and raising it cannot recover data that has already expired. |
| `pResolveAccountNames` | `n` | Show friendly account names from AWS Organizations. Needs access to Organizations (management or delegated administrator account). |
| `pLakeFormationEnabled` | `n` | Create the Lake Formation grants Quick Sight needs. See [Lake Formation setup](#lake-formation-setup). |
| `pLambdaLogLevel` | `INFO` | Collector log level: `DEBUG`, `INFO`, `WARNING`, `ERROR` or `CRITICAL`. |
| `pStateMachineLogLevel` | `ERROR` | State machine logging: `ALL`, `ERROR`, `FATAL` or `OFF`. Use `ALL` to diagnose a failed account or Region. |
| `pSpiceRefreshHour` | `02` | UTC hour (two digits, `00` to `23`) of the daily SPICE refresh of both datasets. Runs started from Step Functions also refresh both datasets when they finish. |
| `pDashboardVersion` | `1` | Change this to republish the dashboard when the analysis definition changes. `make deploy` does it for you. |

Only one `KMSGovernance` stack can exist per account and Region, because the solution creates resources with fixed names.

</details>

## Updating the dashboard after you change the analysis

Edits to the analysis, in the console or through a changed template, do not reach the published dashboard on their own. CloudFormation sees no difference in the dashboard resources, so it leaves the dashboard on its previous snapshot.

- **With `make deploy`** (recommended): it derives `pDashboardVersion` from a hash of the analysis definition, so the dashboard is republished exactly when the analysis changes.

  ```bash
  make deploy                              # uses samconfig.toml
  make deploy CONFIG=path/to/other.toml    # use a different config
  make dashboard-version                   # print the derived value only
  ```

- **With `sam deploy`:** change `pDashboardVersion` yourself, for example from `1` to `2`, on every deploy that changes the analysis.

## Troubleshooting

<details>
<summary>Keys show <code>No Access</code></summary>

`lastusedstatus` or `rotationhistorystatus` is `No Access` when a call is denied. Check, in this order:

1. The member StackSet is deployed to that account and is up to date. A reader role from an older version of the template lacks `kms:GetKeyLastUsage`, `kms:ListKeyRotations`, `kms:ListGrants`, `kms:GetKeyRotationStatus` and `kms:DescribeCustomKeyStores`.
2. The key's key policy allows the reader role, for example through the statement that enables IAM policies for the account.
3. The Lambda log. The collector reports `No Access` for any error from `GetKeyLastUsage`, including throttling, and logs a warning. Set `pLambdaLogLevel=DEBUG` to see each call.

</details>

<details>
<summary>The dashboard is empty</summary>

- **Before the first refresh.** A new deployment creates empty SPICE datasets. Start the state machine once and wait for the refresh. See [After you deploy](#after-you-deploy).
- **After an ad-hoc run.** Runs started from Step Functions refresh both datasets when they finish. If you invoked the collector Lambda directly, or a refresh was skipped because another was in progress, create the two ingestions manually with the commands in [After you deploy](#after-you-deploy).
- **The scheduled refresh ran before any data existed.** On the first night the refresh at `pSpiceRefreshHour` loads nothing if the 00:00 collection has not completed. Start the state machine and refresh again.
- **A failed account or Region.** The state machine records a failed iteration and carries on, so the run still shows as succeeded. Set `pStateMachineLogLevel=ALL` and check the execution history.
- **A Lake Formation error.** See below.

</details>

<details>
<summary>Quick Sight reports insufficient Lake Formation permissions</summary>

The Governance account uses Lake Formation and the grants for Quick Sight are missing. Deploy with `pLakeFormationEnabled=y` and make sure later deployments pass it again. See [Lake Formation setup](#lake-formation-setup).

</details>

<details>
<summary>Some keys show <code>Listed only</code></summary>

`readstatus` is `Listed only` when the reader role could list a key but not read its key policy or `DescribeKey` output, usually because the key policy does not allow the role. The key is still counted, but most of its metadata columns are blank, its state shows as `Unknown`, and it is included in the **# Keys Denying Read** count on the first tab. To fix it, add a key policy statement that allows the reader role (or enables IAM policies for the account), then run the collection again.

</details>

## What's changed from v1

This release is a substantial update of the original solution.

**Key usage comes from `GetKeyLastUsage`.** v1 searched CloudTrail (`LookupEvents`, last 24 hours) for a configurable list of KMS actions. The collector now calls `GetKeyLastUsage` once per key. It no longer queries CloudTrail, the member role no longer needs `cloudtrail:LookupEvents`, and the configurable action list is gone. Each key is `Used`, `Not Used` or `No Access`. Per-principal CloudTrail details that v1 showed (user name, source IP address, encryption context, event source and identity type) are not collected.

**More data per key.** Rotation setting and history, Multi-Region layout, imported key material expiry, custom key store details, supported algorithms and grants. Keys the reader role cannot fully read are still counted, as `Listed only`.

**Quick Sight.**

- Two SPICE datasets replace the single DIRECT_QUERY dataset: `kms-insights-data-set` (59 columns, was 23) and `kms-grants-data-set` (8 columns).
- The analysis has four tabs, and **Key Summary (Workshop)** is now the default tab. v1 had one tab.
- A read-only dashboard is published from CloudFormation next to the analysis.

**Deployment.** New parameters (`pResolveAccountNames`, `pLakeFormationEnabled`, `pDataRetentionInDays`, `pLambdaLogLevel`, `pStateMachineLogLevel`, `pSpiceRefreshHour`, `pDashboardVersion`), optional Lake Formation grants, a `Makefile` and a `samconfig.toml.sample`. The daily collection now starts at 00:00 UTC instead of 09:00 UTC. The data bucket expires objects after `pDataRetentionInDays`.

### Upgrading from v1

> [!IMPORTANT]
> Update the member account StackSet **before** you deploy the new Governance stack. The reader role needs new permissions, and the role was renamed.

1. **Update the StackSet with the new `member-stack-set/member-account-kmsread-role.yaml`.** The role now also allows `kms:ListGrants`, `kms:GetKeyRotationStatus`, `kms:ListKeyRotations`, `kms:GetKeyLastUsage` and `kms:DescribeCustomKeyStores`, and no longer allows `cloudtrail:LookupEvents`. Without the update, keys report `No Access` and the rotation, grants and custom key store columns stay empty.
2. **Supply the new parameters.** The role was renamed from `XA-KMSRead-Role` to `kms-insights-app-xa-reader`, and the parameters changed from `KMSReadLambdaAccount`, `KMSReadRoleName` and `KMSReadLambdaRoleName` to `KMSGovernanceAccountId` (required), `IAMRoleName` and `KMSGovernanceLambdaRoleName`. The update therefore replaces the role in each member account. The collector looks for the new role name, so it cannot read an account until that account's StackSet instance is updated.
3. **Deploy the Governance stack.** Pass your parameters, including `pQuickSightUserNameArn`.
4. **Populate the datasets.** The SPICE datasets start empty. Start the state machine once.
5. **Review custom analyses.** The v1 columns `username`, `sourceipaddress`, `eventsource`, `useridentitytype`, `encryptioncontext`, `concern` and `alias` no longer exist (`aliases` replaces `alias`). Analyses you built on the v1 dataset will need updating.

The data buckets keep their names, so existing data stays in place. See [Update StackSets](https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/stacksets-update.html) for how to update a StackSet.

## Clean up

> [!CAUTION]
> Deleting the stack deletes the collected data in S3, the Quick Sight datasets, analysis and dashboard. Export anything you want to keep first.

**1. Delete the Governance stack.** In the Governance account:

```bash
aws cloudformation delete-stack --stack-name KMSGovernance --region <region>
```

This also deletes the nested `KMSDataCollector` and `KMSAnalytics` stacks, including the state machine, Lambda functions and their log groups, Glue and Athena resources, the Quick Sight data source, datasets, analysis and dashboard, and the Lake Formation grants.

**2. Empty the buckets if the delete fails.** The templates set no `DeletionPolicy`, so nothing is retained on purpose. But the solution creates three S3 buckets with versioning enabled, and CloudFormation cannot delete a bucket that still holds objects. If the stack ends in `DELETE_FAILED`, empty the buckets in the S3 console with **Empty**, which removes every object version and delete marker, and delete the stack again:

| Bucket | Holds |
| --- | --- |
| `<pS3BucketPrefix>-data-<account-id>-<region>` | The collected KMS data. |
| `<pS3BucketPrefix>-athena-query-<account-id>-<region>` | Athena query results. |
| `<pS3BucketPrefix>-log-bucket-<account-id>-<region>` | S3 access logs for the other two buckets. Empty it last, because the other buckets keep writing to it until they are gone. |

**3. Delete the member StackSet.** From the management or delegated administrator account, delete the stack instances first, then the StackSet. Add `--call-as DELEGATED_ADMIN` if you use a delegated administrator.

```bash
aws cloudformation delete-stack-instances --stack-set-name <stackset-name> \
  --deployment-targets OrganizationalUnitIds=<ou-id> \
  --regions <region> --no-retain-stacks
aws cloudformation delete-stack-set --stack-set-name <stackset-name>
```

For a self-managed StackSet, use `--accounts <account-id>` instead of `--deployment-targets`.

**What remains after clean up:**

- The solution's KMS key (`alias/kms-insights-key`) is scheduled for deletion with a 20-day waiting period, and is removed at the end of it. To keep it, cancel the deletion with `aws kms cancel-key-deletion` during that period (the key is then disabled until you enable it).
- Your AWS Quick subscription and users are not part of the stack and are not changed.
- If you deployed with SAM's managed bucket (`resolve_s3 = true`), the `aws-sam-cli-managed-default` stack and its bucket hold your build artifacts. Other SAM applications may use them, so delete them only if you no longer need them.

## Security

See [CONTRIBUTING](CONTRIBUTING.md#security-issue-notifications) for more information.

## License

This library is licensed under the MIT-0 License. See the [LICENSE](LICENSE) file.
