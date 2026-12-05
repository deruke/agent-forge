# Cloud-Native Security Reference

Quick-reference companion to the CloudNativeTesting workflow. Contains detection matrices, CIS benchmarks, checklists, default credentials, common misconfigurations, SSRF exploitation guides, and tool installation instructions.

---

## Cloud Provider Detection Matrix

| Provider | DNS Patterns | HTTP Headers | Error Page Signatures | IP Ranges Source URL |
|---|---|---|---|---|
| **AWS** | `*.amazonaws.com`, `*.cloudfront.net`, `*.elb.amazonaws.com`, `*.elasticbeanstalk.com`, `*.s3.amazonaws.com` | `x-amz-request-id`, `x-amz-id-2`, `x-amzn-requestid`, `Server: AmazonS3`, `Server: CloudFront`, `x-amz-cf-id` | `<Code>NoSuchBucket</Code>`, `<Code>AccessDenied</Code>`, `<Code>NoSuchKey</Code>` | https://ip-ranges.amazonaws.com/ip-ranges.json |
| **Azure** | `*.azurewebsites.net`, `*.blob.core.windows.net`, `*.cloudapp.azure.com`, `*.azure-api.net`, `*.azureedge.net`, `*.database.windows.net` | `x-ms-request-id`, `x-ms-version`, `x-azure-ref`, `x-ms-blob-type` | `The specified resource does not exist`, `BlobNotFound`, `ContainerNotFound`, `AuthenticationFailed` | https://www.microsoft.com/en-us/download/details.aspx?id=56519 |
| **GCP** | `*.appspot.com`, `*.run.app`, `*.cloudfunctions.net`, `*.storage.googleapis.com`, `*.a.run.app` | `x-goog-generation`, `x-goog-metageneration`, `x-cloud-trace-context`, `x-goog-hash`, `server: Google Frontend` | `NoSuchKey`, `BucketNotFoundException`, `Not Found` | https://www.gstatic.com/ipranges/cloud.json |
| **DigitalOcean** | `*.digitaloceanspaces.com`, `*.ondigitalocean.app`, `*.k8s.ondigitalocean.com` | `x-do-req-id`, `Server: DigitalOcean` | `NoSuchBucket`, `NoSuchKey` | Not officially published; use ASN lookup AS14061 |
| **Heroku** | `*.herokuapp.com`, `*.herokussl.com` | `Via: 1.1 vegur`, `Server: Cowboy`, `x-request-id` | `no-such-app.herokuapp.com`, `Application Error` | Not officially published; use ASN lookup |
| **Vercel** | `*.vercel.app`, `*.now.sh` | `x-vercel-id`, `x-vercel-cache`, `server: Vercel` | `The deployment could not be found`, `DEPLOYMENT_NOT_FOUND` | Not officially published |

---

## Kubernetes CIS Benchmark Quick Reference

Condensed from CIS Kubernetes Benchmark v1.8. Format: Check ID | Description | Test Command | Expected Result | Severity.

### API Server

| Check ID | Description | Test Command | Expected | Severity |
|---|---|---|---|---|
| 1.2.1 | Ensure anonymous-auth is disabled | `ps -ef \| grep kube-apiserver \| grep anonymous-auth` | `--anonymous-auth=false` | CRITICAL |
| 1.2.2 | Ensure basic-auth-file is not set | `ps -ef \| grep kube-apiserver \| grep basic-auth` | Not present | CRITICAL |
| 1.2.3 | Ensure token-auth-file is not set | `ps -ef \| grep kube-apiserver \| grep token-auth-file` | Not present | HIGH |
| 1.2.4 | Ensure kubelet-https is enabled | `ps -ef \| grep kube-apiserver \| grep kubelet-https` | `--kubelet-https=true` or not present (default true) | HIGH |
| 1.2.5 | Ensure audit-log-path is set | `ps -ef \| grep kube-apiserver \| grep audit-log-path` | Path is set | HIGH |
| 1.2.6 | Ensure audit-log-maxage >= 30 | `ps -ef \| grep kube-apiserver \| grep audit-log-maxage` | `>=30` | MEDIUM |
| 1.2.7 | Ensure audit-log-maxbackup >= 10 | `ps -ef \| grep kube-apiserver \| grep audit-log-maxbackup` | `>=10` | MEDIUM |
| 1.2.8 | Ensure audit-log-maxsize >= 100 | `ps -ef \| grep kube-apiserver \| grep audit-log-maxsize` | `>=100` | MEDIUM |
| 1.2.9 | Ensure --authorization-mode includes RBAC | `ps -ef \| grep kube-apiserver \| grep authorization-mode` | Includes `RBAC`, excludes `AlwaysAllow` | CRITICAL |
| 1.2.10 | Ensure admission control includes EventRateLimit | `ps -ef \| grep kube-apiserver \| grep enable-admission-plugins` | Includes `EventRateLimit` | MEDIUM |
| 1.2.11 | Ensure AlwaysAdmit is not enabled | `ps -ef \| grep kube-apiserver \| grep enable-admission-plugins` | Does NOT include `AlwaysAdmit` | CRITICAL |
| 1.2.12 | Ensure ServiceAccount admission controller enabled | `ps -ef \| grep kube-apiserver \| grep disable-admission-plugins` | `ServiceAccount` not disabled | HIGH |
| 1.2.13 | Ensure NodeRestriction admission enabled | `ps -ef \| grep kube-apiserver \| grep enable-admission-plugins` | Includes `NodeRestriction` | HIGH |
| 1.2.14 | Ensure encryption-provider-config is set | `ps -ef \| grep kube-apiserver \| grep encryption-provider-config` | Config path set | HIGH |
| 1.2.15 | Ensure TLS cert and key files are set | `ps -ef \| grep kube-apiserver \| grep tls-cert-file` | Both `--tls-cert-file` and `--tls-private-key-file` set | CRITICAL |

### Controller Manager

| Check ID | Description | Test Command | Expected | Severity |
|---|---|---|---|---|
| 1.3.1 | Ensure terminated-pod-gc-threshold is set | `ps -ef \| grep kube-controller \| grep terminated-pod-gc-threshold` | Value set (e.g., 12500) | MEDIUM |
| 1.3.2 | Ensure service-account-private-key-file is set | `ps -ef \| grep kube-controller \| grep service-account-private-key-file` | Path set | HIGH |
| 1.3.3 | Ensure root-ca-file is set | `ps -ef \| grep kube-controller \| grep root-ca-file` | Path set | HIGH |
| 1.3.4 | Ensure use-service-account-credentials is true | `ps -ef \| grep kube-controller \| grep use-service-account-credentials` | `=true` | HIGH |
| 1.3.5 | Ensure bind-address is 127.0.0.1 | `ps -ef \| grep kube-controller \| grep bind-address` | `127.0.0.1` | MEDIUM |

### Scheduler

| Check ID | Description | Test Command | Expected | Severity |
|---|---|---|---|---|
| 1.4.1 | Ensure profiling is disabled | `ps -ef \| grep kube-scheduler \| grep profiling` | `--profiling=false` | MEDIUM |
| 1.4.2 | Ensure bind-address is 127.0.0.1 | `ps -ef \| grep kube-scheduler \| grep bind-address` | `127.0.0.1` | MEDIUM |
| 1.4.3 | Ensure kubeconfig permissions 644 or more restrictive | `stat -c %a /etc/kubernetes/scheduler.conf` | `644` or stricter | MEDIUM |

### etcd

| Check ID | Description | Test Command | Expected | Severity |
|---|---|---|---|---|
| 2.1 | Ensure cert-file and key-file are set | `ps -ef \| grep etcd \| grep -E "cert-file\|key-file"` | Both set | CRITICAL |
| 2.2 | Ensure client-cert-auth is true | `ps -ef \| grep etcd \| grep client-cert-auth` | `=true` | CRITICAL |
| 2.3 | Ensure auto-tls is not enabled | `ps -ef \| grep etcd \| grep auto-tls` | `--auto-tls` not present or `=false` | CRITICAL |
| 2.4 | Ensure peer-cert-file and peer-key-file are set | `ps -ef \| grep etcd \| grep -E "peer-cert-file\|peer-key-file"` | Both set | HIGH |
| 2.5 | Ensure peer-client-cert-auth is true | `ps -ef \| grep etcd \| grep peer-client-cert-auth` | `=true` | HIGH |

### Worker Nodes -- Kubelet

| Check ID | Description | Test Command | Expected | Severity |
|---|---|---|---|---|
| 4.2.1 | Ensure anonymous-auth is false | `ps -ef \| grep kubelet \| grep anonymous-auth` or check config YAML | `false` | CRITICAL |
| 4.2.2 | Ensure authorization-mode is not AlwaysAllow | `ps -ef \| grep kubelet \| grep authorization-mode` | `Webhook` | CRITICAL |
| 4.2.3 | Ensure client CA file is configured | `ps -ef \| grep kubelet \| grep client-ca-file` | Path set | HIGH |
| 4.2.4 | Ensure read-only-port is 0 | `ps -ef \| grep kubelet \| grep read-only-port` or check config | `0` | HIGH |
| 4.2.5 | Ensure streaming connection timeouts are set | Check kubelet config for `streamingConnectionIdleTimeout` | Not `0` | MEDIUM |
| 4.2.6 | Ensure protect-kernel-defaults is true | `ps -ef \| grep kubelet \| grep protect-kernel-defaults` | `true` | MEDIUM |
| 4.2.7 | Ensure make-iptables-util-chains is true | Check kubelet config | `true` | MEDIUM |
| 4.2.8 | Ensure rotate-certificates is true | `ps -ef \| grep kubelet \| grep rotate-certificates` | `true` or not set (default true) | MEDIUM |

### Worker Nodes -- Proxy

| Check ID | Description | Test Command | Expected | Severity |
|---|---|---|---|---|
| 4.3.1 | Ensure kube-proxy metrics bind-address is localhost | Check kube-proxy config | `127.0.0.1` | MEDIUM |
| 4.3.2 | Ensure kube-proxy config file permissions are 644 | `stat -c %a /var/lib/kube-proxy/config.conf` | `644` or stricter | MEDIUM |
| 4.3.3 | Ensure kube-proxy config file ownership is root:root | `stat -c %U:%G /var/lib/kube-proxy/config.conf` | `root:root` | MEDIUM |

### Policies -- RBAC

| Check ID | Description | Test Command | Expected | Severity |
|---|---|---|---|---|
| 5.1.1 | Ensure cluster-admin role is used sparingly | `kubectl get clusterrolebindings -o json \| jq '.items[] \| select(.roleRef.name=="cluster-admin")'` | Minimal bindings | CRITICAL |
| 5.1.2 | Minimize access to secrets | `kubectl get clusterroles -o json \| jq '.items[] \| select(.rules[].resources[] == "secrets")'` | Limited roles | HIGH |
| 5.1.3 | Minimize wildcard use in RBAC | `kubectl get clusterroles -o json \| jq '.items[] \| select(.rules[].verbs[] == "*")'` | No wildcards in custom roles | HIGH |
| 5.1.4 | Minimize access to create pods | `kubectl get clusterroles -o json \| jq '.items[] \| select(.rules[] \| .resources[] == "pods" and .verbs[] == "create")'` | Limited | HIGH |
| 5.1.5 | Ensure default service accounts are not active | `kubectl get clusterrolebindings -o json \| jq '.items[] \| select(.subjects[]?.name == "default")'` | No bindings to default SA | MEDIUM |

### Policies -- Pod Security

| Check ID | Description | Test Command | Expected | Severity |
|---|---|---|---|---|
| 5.2.1 | Minimize privileged containers | `kubectl get pods -A -o json \| jq '.items[] \| select(.spec.containers[].securityContext.privileged==true)'` | None except system | CRITICAL |
| 5.2.2 | Minimize containers with allowPrivilegeEscalation | `kubectl get pods -A -o json \| jq '.items[] \| select(.spec.containers[].securityContext.allowPrivilegeEscalation==true)'` | None | HIGH |
| 5.2.3 | Minimize root containers | `kubectl get pods -A -o json \| jq '.items[] \| select(.spec.containers[].securityContext.runAsNonRoot\!=true)'` | All set to true | HIGH |
| 5.2.4 | Minimize NET_RAW capability | `kubectl get pods -A -o json \| jq '.items[] \| select(.spec.containers[].securityContext.capabilities.add[]? == "NET_RAW")'` | None | MEDIUM |
| 5.2.5 | Ensure PodSecurity admission is configured | `kubectl get ns -o json \| jq '.items[].metadata.labels \| select(."pod-security.kubernetes.io/enforce")'` | Labels present | HIGH |

### Policies -- Network

| Check ID | Description | Test Command | Expected | Severity |
|---|---|---|---|---|
| 5.3.1 | Ensure CNI supports NetworkPolicy | Check CNI plugin (Calico, Cilium, Weave) | Supported CNI | HIGH |
| 5.3.2 | Ensure default deny NetworkPolicy per namespace | `kubectl get networkpolicies -A` | Default deny in each ns | HIGH |
| 5.3.3 | Ensure all namespaces have NetworkPolicies | Loop through namespaces, check for policies | At least one policy per ns | MEDIUM |

### Policies -- Secrets

| Check ID | Description | Test Command | Expected | Severity |
|---|---|---|---|---|
| 5.4.1 | Prefer using secrets as files over env vars | `kubectl get pods -A -o json \| jq '.items[].spec.containers[].env[]? \| select(.valueFrom.secretKeyRef)'` | Minimal env-based secrets | MEDIUM |
| 5.4.2 | Ensure external secret storage is used | Check for external-secrets operator, Vault, etc. | External store configured | HIGH |
| 5.4.3 | Ensure encryption at rest for secrets | `kubectl get apiserver -o json` / check EncryptionConfiguration | `aescbc`, `kms`, or `secretbox` provider | CRITICAL |

---

## Cloud Storage Security Checklist

### AWS S3 (12 Checks)

| # | Check | Command / Method | Severity |
|---|---|---|---|
| 1 | Block Public Access (account level) | `aws s3control get-public-access-block --account-id ${ACCT}` | CRITICAL |
| 2 | Block Public Access (bucket level) | `aws s3api get-public-access-block --bucket ${BUCKET}` | CRITICAL |
| 3 | Bucket ACL not public | `aws s3api get-bucket-acl --bucket ${BUCKET}` | CRITICAL |
| 4 | Bucket policy does not allow `*` principal | `aws s3api get-bucket-policy --bucket ${BUCKET}` | CRITICAL |
| 5 | Server-side encryption enabled | `aws s3api get-bucket-encryption --bucket ${BUCKET}` | HIGH |
| 6 | Versioning enabled | `aws s3api get-bucket-versioning --bucket ${BUCKET}` | MEDIUM |
| 7 | MFA delete enabled | `aws s3api get-bucket-versioning --bucket ${BUCKET}` | MEDIUM |
| 8 | Logging enabled | `aws s3api get-bucket-logging --bucket ${BUCKET}` | MEDIUM |
| 9 | Lifecycle policy configured | `aws s3api get-bucket-lifecycle-configuration --bucket ${BUCKET}` | LOW |
| 10 | Object Lock for compliance | `aws s3api get-object-lock-configuration --bucket ${BUCKET}` | LOW |
| 11 | Cross-region replication if required | `aws s3api get-bucket-replication --bucket ${BUCKET}` | LOW |
| 12 | TLS enforced in bucket policy | Check policy for `aws:SecureTransport` condition | HIGH |

### Azure Blob Storage (10 Checks)

| # | Check | Command / Method | Severity |
|---|---|---|---|
| 1 | Public access disabled on storage account | `az storage account show --name ${ACCT} --query allowBlobPublicAccess` | CRITICAL |
| 2 | Container access level is private | `az storage container show --name ${CONTAINER} --account-name ${ACCT} --query publicAccess` | CRITICAL |
| 3 | Encryption at rest (default SSE) | `az storage account show --name ${ACCT} --query encryption` | HIGH |
| 4 | Customer-managed keys if required | `az storage account show --name ${ACCT} --query encryption.keySource` | MEDIUM |
| 5 | HTTPS only (secure transfer required) | `az storage account show --name ${ACCT} --query enableHttpsTrafficOnly` | HIGH |
| 6 | Network rules restrict access | `az storage account show --name ${ACCT} --query networkRuleSet` | HIGH |
| 7 | Private endpoint configured | `az storage account show --name ${ACCT} --query privateEndpointConnections` | MEDIUM |
| 8 | Soft delete enabled for blobs | `az storage blob service-properties show --account-name ${ACCT} --query deleteRetentionPolicy` | MEDIUM |
| 9 | Diagnostic logging enabled | `az monitor diagnostic-settings list --resource ${RESOURCE_ID}` | MEDIUM |
| 10 | SAS tokens have minimal scope and expiry | Review SAS token generation code | HIGH |

### GCP Cloud Storage (10 Checks)

| # | Check | Command / Method | Severity |
|---|---|---|---|
| 1 | Uniform bucket-level access enabled | `gsutil uniformbucketlevelaccess get gs://${BUCKET}` | CRITICAL |
| 2 | No allUsers or allAuthenticatedUsers IAM bindings | `gsutil iam get gs://${BUCKET}` | CRITICAL |
| 3 | Public access prevention enforced | `gcloud storage buckets describe gs://${BUCKET} --format="value(public_access_prevention)"` | CRITICAL |
| 4 | Encryption (Google-managed or CMEK) | `gsutil encryption get gs://${BUCKET}` | HIGH |
| 5 | Bucket logging enabled | `gsutil logging get gs://${BUCKET}` | MEDIUM |
| 6 | Object versioning enabled | `gsutil versioning get gs://${BUCKET}` | MEDIUM |
| 7 | Retention policy set | `gsutil retention get gs://${BUCKET}` | LOW |
| 8 | VPC Service Controls if sensitive | Check VPC SC perimeter | HIGH |
| 9 | Domain-restricted sharing enforced (org policy) | `gcloud resource-manager org-policies describe constraints/iam.allowedPolicyMemberDomains --organization=${ORG_ID}` | MEDIUM |
| 10 | Object lifecycle management configured | `gsutil lifecycle get gs://${BUCKET}` | LOW |

---

## Default Credentials Reference

| Service | Default Username | Default Password | Notes |
|---|---|---|---|
| Kubernetes Dashboard | N/A | Token-based | Often accessible without auth if exposed |
| etcd | N/A | N/A | Often no auth; check for client-cert-auth |
| Docker Registry | N/A | N/A | v2 API often unauthenticated |
| Jenkins | admin | admin | Setup wizard sets password; check `/script` |
| GitLab | root | 5iveL\!fe | Changed on first login; older installs may persist |
| Grafana | admin | admin | Prompted to change on first login |
| Prometheus | N/A | N/A | No built-in auth; relies on reverse proxy |
| Kibana | elastic | changeme | Older versions; 8.x generates password at setup |
| Elasticsearch | elastic | changeme | Pre-8.x default; 8.x auto-generates |
| MongoDB | N/A | N/A | No auth by default unless `--auth` flag |
| Redis | N/A | N/A | No auth by default; check `requirepass` |
| RabbitMQ | guest | guest | Only from localhost by default |
| PostgreSQL | postgres | postgres | Sometimes empty password |
| MySQL | root | (empty) | Empty password common in dev |
| Consul | N/A | N/A | ACL disabled by default |
| Vault | N/A | N/A | Root token generated at init; check for dev mode (`vault server -dev`) |
| MinIO | minioadmin | minioadmin | Default root credentials |
| Harbor | admin | Harbor12345 | Default admin password |
| ArgoCD | admin | (auto-generated) | Stored in `argocd-initial-admin-secret`; check `kubectl get secret` |
| Rancher | admin | (set at first login) | Older versions used `admin`/`admin` |
| Traefik Dashboard | N/A | N/A | No auth by default on port 8080 |
| Portainer | admin | (set at first login) | 12-char minimum; older versions had no enforcement |
| Sonarqube | admin | admin | Prompted to change; often left default |
| Nexus Repository | admin | admin123 | Default in Nexus 2.x and early 3.x |
| Apache Airflow | airflow | airflow | Default in standalone/dev mode |
| Keycloak | admin | admin | Default dev/Docker setup |

---

## Common Cloud Misconfigurations

### AWS (10 Misconfigurations)

| # | Misconfiguration | Risk | Severity |
|---|---|---|---|
| 1 | S3 bucket with public ACL or bucket policy allowing `*` | Data exposure, data tampering | CRITICAL |
| 2 | IAM users with `AdministratorAccess` or `*:*` policies | Full account compromise | CRITICAL |
| 3 | Security groups with 0.0.0.0/0 ingress on sensitive ports (22, 3389, 3306, 5432) | Unauthorized access | HIGH |
| 4 | IMDSv1 enabled (no hop limit / token requirement) | SSRF to credential theft | HIGH |
| 5 | RDS instances publicly accessible with weak credentials | Database breach | CRITICAL |
| 6 | CloudTrail disabled or not logging all regions | No audit trail | HIGH |
| 7 | Lambda functions with overly permissive IAM roles | Lateral movement, privilege escalation | HIGH |
| 8 | KMS keys with broad key policies | Encryption bypass | MEDIUM |
| 9 | EBS volumes / snapshots shared publicly | Data exposure | HIGH |
| 10 | Root account without MFA or with active access keys | Full account takeover | CRITICAL |

### Azure (10 Misconfigurations)

| # | Misconfiguration | Risk | Severity |
|---|---|---|---|
| 1 | Storage account allowing public blob access | Data exposure | CRITICAL |
| 2 | NSG with allow-all inbound rules | Unauthorized access | HIGH |
| 3 | Azure AD with no Conditional Access policies | Account compromise | HIGH |
| 4 | Key Vault with overly permissive access policies | Secret/key/cert exposure | HIGH |
| 5 | App Service with FTP enabled and basic auth | Credential interception | MEDIUM |
| 6 | SQL Server with public endpoint and no firewall rules | Database breach | CRITICAL |
| 7 | Managed identity with excessive RBAC roles | Privilege escalation | HIGH |
| 8 | Activity Log / Diagnostic Settings not forwarded to SIEM | No audit trail | MEDIUM |
| 9 | Azure Functions with anonymous authentication | Unauthorized code execution | HIGH |
| 10 | Shared access signatures (SAS) with excessive scope/duration | Persistent unauthorized access | HIGH |

### GCP (10 Misconfigurations)

| # | Misconfiguration | Risk | Severity |
|---|---|---|---|
| 1 | Cloud Storage bucket with allUsers/allAuthenticatedUsers bindings | Data exposure | CRITICAL |
| 2 | Compute instances with default service account and full API scopes | Privilege escalation | HIGH |
| 3 | Firewall rules allowing 0.0.0.0/0 ingress on all ports | Unauthorized access | HIGH |
| 4 | Cloud Functions with `--allow-unauthenticated` | Unauthorized execution | HIGH |
| 5 | Service account keys downloaded and not rotated | Persistent credential exposure | HIGH |
| 6 | BigQuery datasets with public access | Data exposure | CRITICAL |
| 7 | GKE clusters with legacy ABAC enabled | Authorization bypass | HIGH |
| 8 | Cloud SQL with public IP and no authorized networks | Database breach | CRITICAL |
| 9 | Audit logging not enabled for all services | No audit trail | MEDIUM |
| 10 | VPC flow logs disabled | No network visibility | MEDIUM |

---

## SSRF to Cloud Metadata Exploitation Guide

### AWS

**Metadata Endpoint:** `http://169.254.169.254/latest/meta-data/`

| Path | Data Available | Escalation Potential |
|---|---|---|
| `/latest/meta-data/iam/security-credentials/` | Lists IAM role names | Identifies target role |
| `/latest/meta-data/iam/security-credentials/{role}` | AccessKeyId, SecretAccessKey, Token | Assume IAM role, access AWS services |
| `/latest/user-data` | Startup scripts, sometimes contains secrets | Hardcoded passwords, API keys |
| `/latest/meta-data/identity-credentials/ec2/security-credentials/ec2-instance` | Instance identity credentials | Limited but useful for enumeration |
| `/latest/meta-data/network/interfaces/macs/{mac}/vpc-id` | VPC information | Internal network mapping |

**Escalation chain:** SSRF -> metadata -> IAM creds -> `sts:GetCallerIdentity` -> enumerate attached policies -> check for `iam:PassRole`, `sts:AssumeRole`, `lambda:InvokeFunction`, `ec2:RunInstances` -> pivot to higher-privilege role or service.

**Bypass IMDSv2:** IMDSv2 requires a PUT request with TTL header to get a token. SSRF vectors that only support GET cannot exploit IMDSv2. However, check if IMDSv1 is still enabled (both can coexist). Check `HttpTokens` setting: `optional` means v1 works, `required` means v2-only.

### Azure

**Metadata Endpoint:** `http://169.254.169.254/metadata/` (requires `Metadata: true` header)

| Path | Data Available | Escalation Potential |
|---|---|---|
| `/metadata/instance?api-version=2021-02-01` | Full instance details, tags, network config | Internal network mapping |
| `/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/` | Management API OAuth token | Full ARM API access with managed identity permissions |
| `/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://vault.azure.net` | Key Vault OAuth token | Access secrets, keys, certificates |
| `/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://storage.azure.com/` | Storage OAuth token | Access storage accounts |
| `/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://graph.microsoft.com/` | Graph API token | Azure AD enumeration |

**Escalation chain:** SSRF -> metadata (with header) -> managed identity token -> enumerate permissions via ARM API -> check for Key Vault access, Storage access, or Resource Group contributor -> pivot to secrets/data.

**Note:** Azure IMDS requires the `Metadata: true` header. Some SSRF vectors cannot inject custom headers, limiting exploitation. However, redirect-based SSRF may preserve headers.

### GCP

**Metadata Endpoint:** `http://169.254.169.254/computeMetadata/v1/` (requires `Metadata-Flavor: Google` header)

| Path | Data Available | Escalation Potential |
|---|---|---|
| `/computeMetadata/v1/instance/service-accounts/default/token` | OAuth access token | Access GCP APIs with SA permissions |
| `/computeMetadata/v1/instance/service-accounts/default/email` | Service account email | Identify service account |
| `/computeMetadata/v1/instance/service-accounts/default/scopes` | Granted scopes | Understand access boundaries |
| `/computeMetadata/v1/project/attributes/ssh-keys` | Project-wide SSH keys | SSH to other instances |
| `/computeMetadata/v1/instance/attributes/kube-env` | Kubelet credentials (GKE) | Kubernetes cluster access |
| `/computeMetadata/v1/project/project-id` | Project ID | Target identification |

**Escalation chain:** SSRF -> metadata (with header) -> SA token -> enumerate permissions via `testIamPermissions` API -> check for `iam.serviceAccountKeys.create`, `compute.instances.create`, `storage.objects.list` -> create new SA key or pivot to data.

**Note:** GCP retired the legacy `v1beta1` endpoint that did not require a header. The `v1` endpoint requires `Metadata-Flavor: Google`. However, check if the legacy endpoint is still accessible: `http://metadata.google.internal/computeMetadata/v1beta1/`.

---

## Tool Installation & Configuration

### kube-hunter

Remote Kubernetes penetration testing tool.

```bash
# Install via pip
pip3 install kube-hunter

# Run remote scan
kube-hunter --remote ${TARGET}

# Run active (exploitation) scan -- authorized assessments only
kube-hunter --remote ${TARGET} --active

# Run inside cluster (as a pod)
kubectl apply -f https://raw.githubusercontent.com/aquasecurity/kube-hunter/main/job.yaml
```

### kubeaudit

Kubernetes cluster security auditing tool.

```bash
# Install via Go
go install github.com/Shopify/kubeaudit@latest

# Or download binary
# https://github.com/Shopify/kubeaudit/releases

# Audit entire cluster
kubeaudit all

# Audit specific checks
kubeaudit privileged
kubeaudit rootfs
kubeaudit nonroot
kubeaudit image

# Audit a specific manifest file
kubeaudit all -f deployment.yaml
```

### kube-bench

CIS Kubernetes Benchmark compliance checker.

```bash
# Install via Go
go install github.com/aquasecurity/kube-bench@latest

# Or download binary
# https://github.com/aquasecurity/kube-bench/releases

# Run all checks (must run on cluster node)
kube-bench run

# Run specific targets
kube-bench run --targets master
kube-bench run --targets node
kube-bench run --targets etcd
kube-bench run --targets policies

# Output as JSON
kube-bench run --json > kube-bench-results.json

# Run as a Kubernetes Job
kubectl apply -f https://raw.githubusercontent.com/aquasecurity/kube-bench/main/job.yaml
kubectl logs job/kube-bench
```

### Trivy

Comprehensive vulnerability scanner for containers, filesystems, and IaC.

```bash
# Install (macOS)
brew install aquasecurity/trivy/trivy

# Install (Linux)
curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin

# Scan container image
trivy image ${IMAGE_NAME}

# Scan with severity filter
trivy image --severity HIGH,CRITICAL ${IMAGE_NAME}

# Scan Kubernetes cluster
trivy k8s --report summary cluster

# Scan IaC (Terraform, CloudFormation, Dockerfiles)
trivy config .

# Output as JSON
trivy image --format json --output results.json ${IMAGE_NAME}
```

### Grype

Container image vulnerability scanner by Anchore.

```bash
# Install
curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh -s -- -b /usr/local/bin

# Scan image
grype ${IMAGE_NAME}

# Show only fixed vulnerabilities
grype ${IMAGE_NAME} --only-fixed

# Output as JSON
grype ${IMAGE_NAME} --output json > grype-results.json

# Scan from SBOM
syft ${IMAGE_NAME} -o json | grype
```

### cloud_enum

Multi-cloud enumeration tool for discovering cloud resources.

```bash
# Install
git clone https://github.com/initstring/cloud_enum.git
cd cloud_enum
pip3 install -r requirements.txt

# Run enumeration
python3 cloud_enum.py -k ${TARGET_KEYWORD}

# With mutations file for more thorough enumeration
python3 cloud_enum.py -k ${TARGET_KEYWORD} -m mutations.txt

# Specify providers
python3 cloud_enum.py -k ${TARGET_KEYWORD} --disable-azure --disable-gcp  # AWS only

# Output to file
python3 cloud_enum.py -k ${TARGET_KEYWORD} -l results.txt
```

### S3Scanner

AWS S3 bucket permission scanner.

```bash
# Install
pip3 install s3scanner

# Scan single bucket
s3scanner scan --bucket ${BUCKET_NAME}

# Scan from list
s3scanner scan --buckets-file bucket-list.txt

# Dump accessible bucket contents (authorized assessments only)
s3scanner dump --bucket ${BUCKET_NAME} --dump-dir ./s3dump/
```

### ScoutSuite

Multi-cloud security auditing tool -- comprehensive posture assessment.

```bash
# Install
pip3 install scoutsuite

# AWS audit (uses configured credentials)
scout aws

# Azure audit
scout azure --cli

# GCP audit
scout gcp --user-account

# Specify specific services
scout aws --services s3 iam ec2 rds lambda

# Output to custom directory
scout aws --report-dir ./scoutsuite-report/

# Generate only specific rule groups
scout aws --ruleset custom-ruleset.json
```
