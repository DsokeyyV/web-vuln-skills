# Cloud and Internal-Service Attack Surface Checklist

> Authorized testing only. Cloud and internal services are often reached through the web app (SSRF, leaked credentials, exposed CI). Read-only proof first; do not delete, modify, or enumerate beyond what the engagement allows. Reaching an internal host through a pivot does not put it in scope — stop, report, and ask. Pair with [vulns/06-ssrf.md](../vulns/06-ssrf.md), [chains/01-ssrf-to-cloud.md](../chains/01-ssrf-to-cloud.md), and [vulns/21-information-disclosure-secrets-misconfig.md](../vulns/21-information-disclosure-secrets-misconfig.md).

**Engagement:** `$ENGAGEMENT` · **Target:** `$TARGET` · **Cloud provider(s):** ____________ · **Authorized internal ranges:** ____________

## 0. Scope & Rules

- [ ] Cloud accounts, projects, subscriptions, and regions in scope listed explicitly
- [ ] Internal networks/hosts reachable via SSRF explicitly in scope or marked observation-only
- [ ] Approved cloud actions documented (read-only metadata, list, describe, no write/delete)
- [ ] Credential handling plan set (secrets manager, encrypted store, redacted in notes)
- [ ] Rotation owner and timeline named before testing any discovered credential
- [ ] Provider-specific rules checked (bug bounty policy often forbids cloud account access)
- [ ] Stop rule confirmed: stop at credential/metadata evidence; do not use keys to pivot unless authorized

## 1. Cloud Asset Inventory

Reference: [docs/01-recon-and-attack-surface.md](../docs/01-recon-and-attack-surface.md)

- [ ] Object storage names discovered (S3, GCS, Azure Blob) from DNS, JS, mobile, certs, source
- [ ] CDN and edge services mapped (CloudFront, Cloudflare, Akamai, Fastly, Azure Front Door)
- [ ] API gateways and custom domains identified (API Gateway, Apigee, Azure APIM, Kong)
- [ ] Serverless functions and URLs discovered (`*.lambda-url.*`, `*.cloudfunctions.net`, `*.azurewebsites.net`)
- [ ] Compute and container hosts identified (EC2, GCE, Azure VM, ECS, EKS, GKE, AKS, App Service)
- [ ] Databases, caches, queues, and search services fingerprinted (RDS, ElastiCache, SQS, SNS, MQ)
- [ ] Secrets managers and key services identified (Secrets Manager, SSM, Key Vault, Secret Manager)
- [ ] CI/CD systems and artifact registries identified (GitHub, GitLab, Jenkins, ECR, GCR, ACR, npm, PyPI)
- [ ] DNS records mapped to cloud targets (CNAME takeover candidates, stale buckets, dangling records)
- [ ] Third-party SaaS integrations and webhook targets listed with scope status
- [ ] Public cloud storage references collected for later scoped checks (`s3://`, `gs://`, blob URLs)
- [ ] Cloud asset table completed: asset, provider, URL/ARN, exposure, scope status, notes

## 2. Web → Cloud Pivots

Reference: [vulns/06-ssrf.md](../vulns/06-ssrf.md) · [vulns/21-information-disclosure-secrets-misconfig.md](../vulns/21-information-disclosure-secrets-misconfig.md)

- [ ] SSRF entry points mapped (URL fetch, webhooks, imports, renderers, PDF, image proxy, previews)
- [ ] Cloud metadata endpoints checked through confirmed SSRF (read-only, minimal)
- [ ] IMDSv2 behavior tested (token required vs IMDSv1 reachable)
- [ ] ECS task metadata endpoints checked (`169.254.170.2`, task role credentials)
- [ ] EKS web identity / projected service-account tokens checked in container paths
- [ ] GCP metadata server checked (`metadata.google.internal`, `Metadata-Flavor: Google`)
- [ ] Azure managed identity / IMDS checked (`Metadata: true`, managed identity token endpoint)
- [ ] DigitalOcean and Alibaba metadata endpoints checked if provider matches
- [ ] Credentials searched in environment variables, source maps, JS, mobile bundles, CI logs, repos
- [ ] Kubernetes service account tokens and mounted secrets paths noted (`/var/run/secrets/...`)
- [ ] Lambda/function environment variables reviewed for credentials (read-only access)
- [ ] Pivot result classified: metadata reachable, credentials exposed, internal services reachable

```bash
# Metadata probes from an authorized SSRF or test container (read-only)
curl -s -m 5 http://169.254.169.254/latest/meta-data/iam/security-credentials/
curl -s -m 5 -X PUT http://169.254.169.254/latest/api/token \
  -H 'X-aws-ec2-metadata-token-ttl-seconds: 60' -o /dev/null -w '%{http_code}\n'
curl -s -m 5 -H 'Metadata-Flavor: Google' \
  http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token
curl -s -m 5 -H 'Metadata: true' \
  'http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/'
```

## 3. Object Storage Checks

Authorized scope only. No deleting or overwriting objects. Prove write access with a harmless test object only if explicitly permitted, then remove it.

- [ ] Public bucket listing checked (`ListBucket` / container listing) on in-scope buckets
- [ ] Public object read checked for discovered bucket names
- [ ] Write / delete permissions tested only with explicit permission and a harmless test object
- [ ] Bucket policies, ACLs, and public access block settings reviewed (read-only API calls)
- [ ] Predictable bucket naming variants checked (dev, staging, backups, logs, static, media)
- [ ] Origin access reviewed (direct bucket access bypassing CDN restrictions)
- [ ] Bucket website endpoints and custom domains reviewed
- [ ] Directory listing, error messages, and region redirects noted
- [ ] Signed URL behavior reviewed (expiry, scope, replay)
- [ ] Any test object uploaded is recorded, removed, and logged in cleanup

```bash
# Read-only AWS S3 checks (profile is a local engagement profile, never hardcode keys)
aws s3api get-public-access-block --bucket <bucket> --profile "$ENGAGEMENT"
aws s3api get-bucket-policy --bucket <bucket> --profile "$ENGAGEMENT"
aws s3api get-bucket-acl --bucket <bucket> --profile "$ENGAGEMENT"
aws s3 ls "s3://<bucket>/" --profile "$ENGAGEMENT" | head -20
# GCP / Azure equivalents
gsutil iam get "gs://<bucket>"
gcloud storage buckets describe "gs://<bucket>" --format='default'
az storage container list --account-name <account> --auth-mode login -o table
```

## 4. Cloud IAM Review (Obtained Credentials)

Read-only only. Do not create users, keys, policies, or role trusts. Do not assume roles with broader privileges unless explicitly approved.

- [ ] Caller identity confirmed first (`sts get-caller-identity`, `az account show`, `gcloud auth list`)
- [ ] Effective permissions enumerated from attached and inline policies (read-only listing)
- [ ] Group and role memberships mapped for the obtained principal
- [ ] Privilege escalation paths identified by reading policies, not by exploiting them
- [ ] Cross-account and federated trust policies reviewed for over-broad principals
- [ ] Permission boundaries, SCPs, and guardrails noted
- [ ] Token expiry and scope recorded; do not refresh or persist access
- [ ] Blast radius summarized: what the credential can read, write, or assume
- [ ] Findings reported as exposure; rotated by the client before any further use

```bash
aws sts get-caller-identity --profile "$ENGAGEMENT"
aws iam list-attached-user-policies --user-name <user> --profile "$ENGAGEMENT"
aws iam list-user-policies --user-name <user> --profile "$ENGAGEMENT"
aws iam list-attached-role-policies --role-name <role> --profile "$ENGAGEMENT"
aws iam get-policy-version --policy-arn <policy-arn> --version-id <v> --profile "$ENGAGEMENT"
gcloud projects get-iam-policy <project-id> --format=json | head -40
az role assignment list --assignee <principal-id> -o table
```

## 5. CI/CD & Supply Chain

- [ ] Public repositories checked for committed secrets, `.env`, CI logs, and build artifacts
- [ ] GitHub Actions workflows reviewed (pull_request_target, script injection, artifact trust)
- [ ] Actions artifacts and caches checked for secrets or deployable packages (in scope only)
- [ ] npm / PyPI / container registry tokens searched in repos, configs, and images
- [ ] Jenkins endpoints checked for unauthenticated access, script console, and build logs
- [ ] GitLab endpoints checked for public projects, CI variables exposure, and runners
- [ ] Artifact registries checked for default credentials and anonymous pull/push
- [ ] Deployment hooks and webhooks checked for weak authentication and secret leakage
- [ ] Third-party dependencies and package confusion risk noted (without publishing packages)
- [ ] Any exposed token reported immediately for rotation; no use beyond validation

## 6. Serverless & Containers

- [ ] Lambda/function environment variables reviewed (read-only) for secrets and config
- [ ] Function URLs and API Gateway routes checked for missing auth
- [ ] Event sources and triggers reviewed for injection into downstream functions
- [ ] ECS task definitions and task role permissions reviewed (read-only)
- [ ] EKS/GKE/AKS workload identities and service account token mounts identified
- [ ] Container registry access checked for anonymous read and weak auth
- [ ] Docker API exposed on 2375/2376 checked read-only (`/version`, `/info`)
- [ ] Kubernetes API checked read-only (`/version`, `/api`, namespace listing with obtained token)
- [ ] Kubelet API (10250/10255) checked for unauthenticated read endpoints (in scope only)
- [ ] etcd (2379/2380) checked read-only for version/health; no key writes
- [ ] Container escape paths noted only as observations unless explicitly authorized

```bash
kubectl auth can-i --list 2>/dev/null
kubectl get pods,serviceaccounts -A 2>/dev/null | head -30
curl -s -m 5 "http://<internal-host>:2375/version"
curl -s -m 5 "http://<internal-host>:2379/version"
curl -sk -m 5 -H "Authorization: Bearer $TOKEN" "https://<internal-host>:6443/version"
```

## 7. Internal Services

Reference: [vulns/06-ssrf.md](../vulns/06-ssrf.md) · [chains/01-ssrf-to-cloud.md](../chains/01-ssrf-to-cloud.md)

Use only where network reach (SSRF, VPN, test container) and scope both allow. Read-only commands only.

- [ ] Redis (6379): `INFO`, `PING`, key listing; no `CONFIG SET`, no `MODULE LOAD`
- [ ] MongoDB (27017): auth status, database listing; no writes
- [ ] Elasticsearch (9200): root, `_cat/indices`, cluster health; no deletes
- [ ] Memcached (11211): `stats`, `version`; no flushing
- [ ] Docker API (2375/2376): version and info only; no container create/exec
- [ ] Kubernetes API (6443/443): version, discovery, read-only resource listing
- [ ] Jenkins (8080/50000): version, login page, unauthenticated routes
- [ ] Consul (8500): leader, health, KV listing; no writes
- [ ] Vault (8200): seal status, version, auth methods; no secret writes
- [ ] etcd (2379): health, version, member list; no key changes
- [ ] RabbitMQ (5672/15672): management version, guest access check (single attempt)
- [ ] SMTP (25/465/587): banner and relay policy; no message sending
- [ ] Databases (MySQL 3306, PostgreSQL 5432, MSSQL 1433): banner, auth method, default creds only if authorized
- [ ] Each reachable service logged with host, port, banner, proof, and scope status
- [ ] Internal host not in scope: record as observation and stop interacting

```bash
# Internal service probes via an authorized tunnel or SSRF (examples)
redis-cli -h <internal-host> -p 6379 INFO server | head -10
curl -s -m 5 "http://<internal-host>:9200/_cat/indices?v" | head -10
curl -s -m 5 "http://<internal-host>:8500/v1/status/leader"
curl -s -m 5 "http://<internal-host>:8200/v1/sys/seal-status"
```

## 8. Metadata & SSRF Chain Documentation

- [ ] Each SSRF step saved: request, payload, response, timestamp, scope check
- [ ] Metadata reach proven with the smallest safe response (role name, token presence)
- [ ] Credentials not printed in full in notes; store references or redacted prefixes
- [ ] Chain worksheet completed ([templates/chain-worksheet.md](../templates/chain-worksheet.md))
- [ ] Each hop labeled validated or hypothetical; unused hops left as path notes
- [ ] Impact stated: credential exposure, internal data access, or pivot potential
- [ ] Cloud provider and service identified for defender remediation
- [ ] Stop point documented (did not use credentials / did not touch out-of-scope host)

## 9. Logging, Monitoring & Evidence

- [ ] Evidence stored per engagement workspace with timestamps and request IDs
- [ ] Callback logs (`$COLLAB`) exported for SSRF and OOB proof
- [ ] CloudTrail / Activity Log / audit log assumptions noted (what defender should see)
- [ ] Command output saved raw and redacted before sharing
- [ ] Screenshots include URL, timestamp, and account context where safe
- [ ] No production user data downloaded; sample output minimized and redacted
- [ ] Report separates observed exposure from proven impact

## 10. Cleanup & Rotation

- [ ] Every credential discovered was reported for immediate rotation; rotation confirmed
- [ ] Test IAM keys, service accounts, and tokens created (if any) deleted and logged
- [ ] Test objects in storage buckets removed; bucket policies restored if changed
- [ ] Test containers, functions, webhooks, and CI jobs removed or disabled
- [ ] Temporary network tunnels, proxies, and listeners shut down
- [ ] Engagement profiles and local credential caches wiped from tester machines
- [ ] Cleanup log signed off with client contact and timestamp

## 11. Reporting & Remediation

- [ ] Findings mapped to root cause (IMDSv1, over-broad role, public bucket, leaked key)
- [ ] Severity reflects demonstrated credential scope and data reach
- [ ] Remediation includes provider-specific hardening (IMDSv2 enforcement, least privilege, bucket block)
- [ ] Defense in depth noted: network egress filtering, SSRF allowlists, secret scanning, rotation
- [ ] Detection recommendations listed (GuardDuty, Security Command Center, Defender, audit alerts)
- [ ] Retest steps provided (verify metadata blocked, bucket private, key revoked, policy scoped)
- [ ] All chain steps labeled validated vs hypothetical; no unsupported takeover claims

```bash
# Read-only verification after client remediation
curl -s -m 5 -o /dev/null -w 'IMDSv2 PUT status=%{http_code}\n' -X PUT \
  "http://169.254.169.254/latest/api/token" -H "X-aws-ec2-metadata-token-ttl-seconds: 60"
aws s3api get-public-access-block --bucket <bucket> --profile "$ENGAGEMENT"
```

---

**Related:** [checklists/web-app.md](web-app.md) · [checklists/api.md](api.md) · [checklists/auth.md](auth.md) · [chains/01-ssrf-to-cloud.md](../chains/01-ssrf-to-cloud.md) · [templates/finding.md](../templates/finding.md)
