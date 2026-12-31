# Mailroom Relay

[![Verify](https://github.com/arlequins/mailroom-relay/actions/workflows/ci.yml/badge.svg)](https://github.com/arlequins/mailroom-relay/actions/workflows/ci.yml)

Archive Gmail API and IMAP messages and attachments in encrypted snapshots. The scheduled container opens mailboxes read-only. Forwarding is off by default. The optional relay.py entry point supports a separate digest. The collector can encrypt new snapshots without holding a decryption key.

**여러 계정의 메일을 백업하고 새 메일을 선별해 전달합니다.** 원본 메일함은 읽기 전용으로 열며, 전달 기능은 별도로 활성화합니다. 샘플 실행에는 실제 계정이나 클라우드가 필요 없습니다.

## Optional scheduled forwarding

Set the production environment secret `RELAY_TARGET_SHA256` to the SHA-256 hex digest of one enrolled, lowercase Gmail address. The release updates the job and runs it once when enabled. Remove the secret and redeploy to stop forwarding. Secrets, addresses and message content do not belong in source control.

Only enrolled Naver, Daum and iCloud accounts use their provider's authenticated SMTP over TLS. The first pass establishes a baseline at each folder's archived UID and tests login. Subsequent passes forward newly archived mail still available on the source server. See forwarding.py for included folders, marketing exclusions and native forwarding exceptions. Source mail is never deleted. Gmail rules are managed independently.

### Reading a forwarded message

Open the forwarded message itself to read the body and open individual files on a phone. The relay builds plain text and mobile HTML alternatives from the message. It keeps text, tables, ordinary web links and embedded JPEG, PNG and GIF images. It discards sender styles, scripts and remote image requests. Some image-only messages still require the source mailbox. An oversized HTML body falls back to readable text. The plain preview is limited to 12,000 characters.

Ordinary attachments appear first, followed by the byte-for-byte `original.eml` for messages up to 12 MiB. The relay copies up to 48 files, reserving room for the original and limiting the outgoing size to 18 MiB or a smaller advertised SMTP limit. A note identifies skipped copies, including nested messages, executable types and files that would exceed the budget. Larger originals retain the existing notice to check the source account. No previous delivery is replayed.

The receiving mailbox and possibly the provider's sent folder retain readable copies. A daily batch is unsuitable for time-sensitive codes. Inspect `state/relay/day-YYYY-MM-DD` for aggregate counts. A rejected delivery can retry on a later day. When acceptance is ambiguous, check the destination before resolving the sending marker to sent or retry. The relay pauses that source to avoid duplicates. Archival has an independent checkpoint.

## Cloud Run daily archive

The container starts cloud_job.py. Mount a Secret Manager JSON version with public_key (public PEM), allowed (SHA-256 digests of normalized addresses) and accounts (addresses mapped to Gmail OAuth grants or provider-issued IMAP app passwords). The default empty map writes an encrypted recovery probe and a readiness checkpoint without opening any mailbox. Verify the probe offline before enrolling accounts. A nonempty job takes a daily lock and records counts under state/day-YYYY-MM-DD. Original messages and folders are encrypted. Daily state and totals contain no raw mail. The digest settings below apply only to direct use of relay.py.

## Failure alerts and historical mail

With forwarding enabled, a failed or missing account, a delivery error, or a stopped worker triggers a daily status notice to the pinned inbox. The alert contains no original messages or account names. The SMTP attempt is guarded by a dated marker. A scheduler outage, a hard timeout or inaccessible credentials may prevent this notice, so monitor the daily reports independently.

For Daum and Hanmail, a transport timeout or disconnect can open a fresh IMAP session up to twice, subject to the remaining runtime. The worker resumes from committed folder UIDs. It records the stage and attempt count without storing exception text. Rejected logins and interrupted message submissions are excluded from automatic reconnection.

A same-day Cloud Run rerun can retry a failed Daum collection once if the failure was a transport error and delivery is unambiguous. It retains the original failure in the private repair record and rechecks forwarding from existing checkpoints. An ambiguous SMTP submission keeps its send marker for manual review. Never reset the daily lock or delete message markers to force a retry.

After normal delivery the worker uses spare time in the existing job for up to three incomplete Gmail accounts in parallel. It never advances a cursor without an archived snapshot. A repeat deployment after collection can list pending Gmail IDs for comparison with local exports. The private bucket holds account-scoped hash prefixes and counts under `state/coverage/`. This inventory does not mark anything archived.

## Connect Gmail on Cloud Run

The desktop enrollment utility opens Google consent separately for each approved mailbox. The worker uses [Gmail read-only access](https://developers.google.com/workspace/gmail/api/auth/scopes) and never accepts an authorization URL from the mounted secret. Existing IMAP entries work alongside Gmail. AWS and the optional digest remain IMAP-only.

1. Enable the Gmail API and create a dedicated Desktop OAuth client in the job project. Keep its JSON outside this checkout. For multiple personal accounts use an External app **In production** before enrolling. Google's [seven-day Testing limit](https://developers.google.com/identity/protocols/oauth2#expiration) cannot be fixed by refreshing more frequently. Reconnect accounts previously authorized in Testing. Publication affects every client in the project. Check verification requirements and restricted-scope policies before offering any access to others.
2. Install the requirements on a trusted operator PC. Use an authenticated gcloud operator with permission to read and add versions of the existing `mailroom-accounts-seoul` secret. Run one enrollment process at a time. Confirm that the public recovery key and approved address digests are already provisioned.
3. Run the command below with the intended Google accounts. The utility uses PKCE and a temporary loopback callback, checks the approved address and the mailbox returned after refreshing, then verifies each new secret version. No browser session or gcloud login is needed by the daily job.

```sh
python connect_gmail.py --project "$PROJECT" --operator "$OPERATOR" --client "$DESKTOP_JSON" first@gmail.com second@gmail.com
```

Rerun to skip previously enrolled accounts. Use `--replace` only for accounts that need new consent. Revocation, a Google password change or time-limited consent can still require reconnection. Check the private daily report for `Reauthorize`. Review old Secret Manager versions after rotation.

The first pass reads raw RFC messages including attachments, spam and trash. Gmail labels are not restored as separate folders. Subsequent runs process new messages before resuming a partial scan. If history has expired, the worker lists messages again and skips previously archived IDs. It keeps opaque message fingerprints and a history cursor per account. A message removed before download is counted as `vanished`. Encrypted snapshots and receipts use the same offline restore format as IMAP.

## Run the recovery demo

Use Python 3.12 in a fresh virtual environment.

```sh
python -m pip install -r requirements.txt
python demo.py
python -m unittest discover -v
```

```text
2 messages | 1 alert | 2 restored | 119 bytes verified
```

A reminder and a newsletter arrive from the same sender. Only the reminder qualifies for the digest. The demo restores both messages and compares every byte. It discards the temporary key and files on exit.

## The write path

```mermaid
flowchart LR
    A[Scheduler] --> B[Cloud Run Job]
    G[Gmail API] -->|gmail.readonly| B
    I[IMAP folders] -->|read only| B
    P[Public key] --> B
    B -->|encrypted chunks| C[(Private bucket)]
    B -->|generation check| D[(UID cursors)]
    B -->|category counts| E[One inbox]
    C --> R[Offline restore]
    K[Private key] --> R
```

| Failure or constraint | Design decision |
| --- | --- |
| Years of old mail | Record the initial UID boundary and run the live lane before bounded historical batches. Backfill never produces alerts. |
| Source mailbox must remain intact | Select folders read-only and fetch with `BODY.PEEK[]`. Test doubles reject writes and non-peek fetches. |
| Crash during upload | Write encrypted chunks and index before advancing the folder cursor. A stale generation fails rather than overwriting progress. |
| Mailbox rebuild | Start a new namespace when UIDVALIDITY changes. |
| Sensitive content in logs or notifications | Match decoded headers locally. Send counts by source alias and category. Logs contain counts, error classes and source positions. |
| Lost or altered archive chunk | Verify object hashes, authenticated encryption, chunk order, path safety and per-file checksums before returning restored bytes. |

## Optional digest operations

1. Generate a key pair on an offline machine with `vault.make_pair()`. Store the returned private PEM securely with an independent recovery copy. The collector only needs the public PEM.
2. Copy [example.json](example.json) outside the checkout. Use provider-specific app passwords. Replace the examples and put the JSON in a private secret mount. Set `MAIL_CONFIG` to its path and `MAIL_BUCKET` to a dedicated bucket. Keep source identifiers stable and opaque. Use unique aliases per mailbox.
3. Run `python relay.py` with the runtime identity scoped to its own bucket and configuration secret. It uses IMAP over TLS on 993 and SMTP over TLS on 465 or STARTTLS on 587. Only enable notifications for sources that need them.
4. Schedule a single-task job once a day. On the first run verify successful collection before relying on the schedule. For recovery, download `objects/` and `snapshots/` and call `vault.restore(folder, private_pem_bytes, new_output_folder)` with pathlib paths. Omit the destination to verify in memory. Test recovery on an isolated copy.

## Delivery

Pull requests and main run lint, unit tests, the offline recovery demo and a container import check. A published, stable `v*` release reruns CI and requires the commit to be reachable from main. A reviewer must approve the protected `production` environment. Deployment uses short-lived GitHub OIDC credentials, pushes the image to Artifact Registry and updates the pre-provisioned job by digest.

Production runs in Seoul (`asia-northeast3`). Keep the daily schedule at 07:00 Asia/Seoul. Use a single active scheduler and the same region for Cloud Run, Artifact Registry, the private bucket and the account secret replica. The environment requires the `REGION` variable and `WIF_PROVIDER`, `DEPLOY_IDENTITY` and `CLOUD_PROJECT` secrets. Restrict federation to the repository ID, owner ID, release workflow, production environment and release tags. The runner needs permission to update only the intended job, write the image repository and act as the dedicated runtime identity. Workload identities that can deploy code must be treated as trusted operators.

## Boundaries

- For IMAP, only folders exposed by IMAP are visible. Gmail labels can repeat a message. Folder snapshots preserve those copies. A message larger than 64 MiB stops its cursor for operator intervention.
- Notifications use inbox headers. Rules are heuristics, not sender authentication. The digest contains no links, attachments, one-time codes or message text.
- A crash between SMTP acceptance and checkpointing may repeat a digest. A failed upload can leave unreferenced encrypted data. Storage keys, sizes, timing, account aliases and cursor counts are visible to the storage administrator.
- The encryption protects stored data. It cannot protect a mailbox from a compromised runtime or detect removal of an entire snapshot without an independent inventory. Check recovery keys, IAM and retention regularly.

## Provisioning and release order

1. Keep Terraform state and variable files outside the public tree. Set `project`, `region`, a globally unique `bucket`, `owner_id`, `repository_id` and the full `repository` slug. Review the plan under [infra](infra/main.tf). A first apply creates a paused schedule, a bootstrap container without a credential mount, and distinct identities for collection, releases and scheduling.
2. Configure the GitHub environment using Terraform's provider and deployer outputs. Require human approval and restrict deployments to version tags. Publish a stable release from main. Verify the deployed digest against Artifact Registry before adding any credentials.
3. Add a Secret Manager version outside Terraform. Set `attach_config=true`, review the plan for an in-place update, and apply it. Run one supervised collection, validate the restored data and inspect the job report. Enable `activate=true` only after that check. Daily runs start at 07:00 Asia/Seoul.
4. Rotate the secret independently. A new release updates only the image. Rolling back uses an approved release of a known good commit. To stop scheduled executions set `activate=false`. Existing executions and stored data are unaffected.

### Optional header previews

The default digest includes counts only. An explicit `preview_categories` array opts selected categories into up to 50 sender and subject previews per inbox. The worker refetches headers by UID at delivery time. Common URLs, long tokens and numeric sequences are masked. A subject can still contain private information, so only enable previews for a trusted destination. The batch never includes message bodies or attachments in notifications.


## AWS collection and recovery

The [Lambda entry point](aws_job.py) runs a read-only archive without sending notifications. The digest and Terraform release steps above apply to Cloud Run. The AWS worker keeps encrypted copies in a versioned S3 bucket and holds only the public encryption key.

1. Make and test an offline recovery key pair. Deploy [the base stack](infra/aws-base.json) and keep the initial secret empty. Register the GitHub OIDC provider for STS in the account if necessary.
2. Build the Python 3.12 x86_64 zip as in [the workflow](.github/workflows/aws.yml), upload it under a unique build key, then provision [the worker](infra/aws-worker.json) with scheduling disabled. Pass the bucket name, artifact key, secret ARN, public PEM, JSON array of SHA-256 digests of trimmed lowercase addresses, and the exact production environment OIDC subject for your repository. Treat the digests as sensitive metadata.
3. Invoke with {"mode":"probe"} and verify the returned snapshot with the offline private key and objects under the probe prefix. Store the address to app-password map directly in Secrets Manager. Never commit credentials, recovery keys or real examples. Enable the schedule with ScheduleState=ENABLED for 07:00 Asia/Seoul.
4. Check daily reports under state/day-YYYY-MM-DD. The first nonempty job reserves that day even if interrupted. A missing result needs investigation. New mail takes priority over historical imports. Remaining batches resume on later runs. A restore reads snapshot references and encrypted objects without deleting them.

For subsequent code updates, protect the production environment with reviewer approval and version tag rules. Set AWS_MAIL_ROLE and AWS_MAIL_FUNCTION as environment secrets. Push a v-aws-* tag from main or manually dispatch on that tag. The workflow runs CI and updates only the function code via OIDC after approval. Keep AWS tags separate from published Cloud Run releases.


## Regional cutover checks

Before any production Terraform apply, check that the private state and operator variables point to the current region, bucket, job, registry, secret and schedule. If the regional resources were migrated outside Terraform, back up the private state and import their new IDs and IAM bindings first. Never apply a plan that replaces a populated bucket or the account secret. Keep the existing deployment image digest and forwarding pin during reconciliation.

For future moves, pause the old clock before enabling the replacement. Compare checksums and object generations at the source, then verify the copied daily lock, account cursors and delivery markers before starting the new clock. A regional move must not trigger a manual delivery replay.
