# VigilSite (`app.vigilsite.com`) — GCP Canary Deployment Runbook

Deploy the VigilSite authenticated portal (Option A: FastAPI + Jinja2 + Firestore Native + read-only SQLite FTS5) in GCP project **`marble-fund`**, region **`europe-west1`**, with all resources strictly prefixed **`vigilsite-*`** and total Canary operating cost capped under **`10 EUR/mo`**.

---

## 1. Architecture & Resource Inventory (`marble-fund`)

| Component | Resource Name | Region / Tier | Notes |
|---|---|---|---|
| Container registry | `vigilsite-app` (Artifact Registry) | `europe-west1` | Stores immutable container images |
| Runtime service | `vigilsite-app` (Cloud Run) | `europe-west1` (`min-instances=0`) | `2Gi` RAM, `1` vCPU, `--no-default-url`, `/health` probe, non-root user |
| Runtime identity | `vigilsite-app-sa@marble-fund.iam.gserviceaccount.com` | Project IAM | Least-privilege Firestore + GCS RO + 4 secrets |
| Digest job | `vigilsite-digest-job` (Cloud Run Job) | `europe-west1` | `2Gi` RAM, `1` vCPU, `600s` timeout, `--max-retries=1` |
| Digest identity | `vigilsite-digest-sa@marble-fund.iam.gserviceaccount.com` | Project IAM | Least-privilege Firestore + GCS RO + 3 secrets + `run.invoker` |
| Digest schedulers | `vigilsite-weekly-digest`, `vigilsite-daily-digest` | `europe-west1` (`Europe/Paris`) | Weekly Mon `08:00`, Daily Mon–Fri `07:30` (with founder rollup) |
| Multi-tenant DB | Firestore Native `(default)` | `eur3` (Permanent Free Tier) | Atomic transactions, native TTL, `deleteProtection` enabled |
| Read-only catalog | `gs://vigilsite-lakehouse/catalog/catalog.sqlite.gz` | `europe-west1` | Downloaded & verified into `/tmp` at boot (versioned hot-reload) |
| Secrets | `vigilsite-session-hmac-key`, `vigilsite-csrf-secret`, `vigilsite-resend-api-key`, `vigilsite-cf-origin-secret` | Secret Manager | Injected at runtime, never baked into images |
| Monitoring | Cloud Monitoring Uptime Check | Global -> `app.vigilsite.com` | HTTPS check on `/health` (`catalog_ready: true`) |
| Edge proxy & DNS | Cloudflare Proxied CNAME (`app.vigilsite.com`) | SSL/TLS **Full (Strict)** | Same-origin `__Host-session` + WAF |

---

## 2. One-Time Infrastructure Provisioning

Set shell defaults (non-destructive):

```bash
export PROJECT_ID="marble-fund"
export REGION="europe-west1"
export SERVICE_NAME="vigilsite-app"
export SA_NAME="vigilsite-app-sa"
export SA_EMAIL="${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"
export BUCKET_NAME="vigilsite-lakehouse"
```

### 2.1 Enable Required APIs

```bash
gcloud services enable \
  run.googleapis.com \
  artifactregistry.googleapis.com \
  firestore.googleapis.com \
  storage.googleapis.com \
  secretmanager.googleapis.com \
  cloudbuild.googleapis.com \
  --project="${PROJECT_ID}"
```

### 2.2 Create Artifact Registry Repository & GCS Catalog Bucket

```bash
gcloud artifacts repositories create "${SERVICE_NAME}" \
  --repository-format=docker \
  --location="${REGION}" \
  --description="VigilSite Canary portal container images" \
  --project="${PROJECT_ID}"

gcloud storage buckets create "gs://${BUCKET_NAME}" \
  --location="${REGION}" \
  --uniform-bucket-level-access \
  --public-access-prevention \
  --project="${PROJECT_ID}"
```

### 2.3 Provision Least-Privilege Runtime Service Account

```bash
gcloud iam service-accounts create "${SA_NAME}" \
  --display-name="VigilSite Portal Cloud Run Runtime" \
  --project="${PROJECT_ID}"

# Firestore Native read/write for tenant state
gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
  --member="serviceAccount:${SA_EMAIL}" \
  --role="roles/datastore.user"

# Read-only access to the pre-indexed ICPE SQLite catalog bucket
gcloud storage buckets add-iam-policy-binding "gs://${BUCKET_NAME}" \
  --member="serviceAccount:${SA_EMAIL}" \
  --role="roles/storage.objectViewer"
```

### 2.4 Create Firestore Native Database (`eur3`) & TTL Policies

If Firestore Native is not yet initialized in `marble-fund`:

```bash
gcloud firestore databases create \
  --location="eur3" \
  --type="firestore-native" \
  --project="${PROJECT_ID}"
```

Enable native TTL policies and deletion protection so expired tokens, sessions, and rolling 30-day swap records purge automatically while protecting production tenant data from accidental database deletion:

```bash
for collection in magic_tokens sessions swap_events; do
  gcloud firestore fields ttls update expires_at \
    --collection-group="${collection}" \
    --enable-ttl \
    --project="${PROJECT_ID}"
done

gcloud firestore databases update \
  --database="(default)" \
  --delete-protection \
  --project="${PROJECT_ID}"
```

### 2.5 Create Secrets in GCP Secret Manager

Generate 256-bit CSPRNG cryptographic keys locally in memory (never written to disk or git) and store them alongside your Resend API key:

```bash
python3 -c "import secrets; print(secrets.token_urlsafe(48), end='')" | \
  gcloud secrets create vigilsite-session-hmac-key --data-file=- --project="${PROJECT_ID}"

python3 -c "import secrets; print(secrets.token_urlsafe(48), end='')" | \
  gcloud secrets create vigilsite-csrf-secret --data-file=- --project="${PROJECT_ID}"

python3 -c "import secrets; print(secrets.token_urlsafe(48), end='')" | \
  gcloud secrets create vigilsite-cf-origin-secret --data-file=- --project="${PROJECT_ID}"

# Provide your Resend API key via stdin (avoid shell history exposure)
read -rs RESEND_KEY && printf '%s' "${RESEND_KEY}" | \
  gcloud secrets create vigilsite-resend-api-key --data-file=- --project="${PROJECT_ID}" && unset RESEND_KEY
```

Grant secret accessor permissions strictly on these four secrets:

```bash
for secret_name in vigilsite-session-hmac-key vigilsite-csrf-secret vigilsite-cf-origin-secret vigilsite-resend-api-key; do
  gcloud secrets add-iam-policy-binding "${secret_name}" \
    --member="serviceAccount:${SA_EMAIL}" \
    --role="roles/secretmanager.secretAccessor" \
    --project="${PROJECT_ID}"
done
```

---

## 3. Build & Upload the Pre-Indexed SQLite FTS5 Catalog

Compile the read-only catalog atomically (with `.sqlite.gz` output) and upload to GCS:

```bash
PYTHONPATH=src uv run python -m vigilsite.catalog.builder \
  --input sample/sandbox/data/sample_250.json \
  --output /tmp/vigilsite-catalog.sqlite \
  --gzip

gcloud storage cp /tmp/vigilsite-catalog.sqlite.gz \
  "gs://${BUCKET_NAME}/catalog/catalog.sqlite.gz" \
  --project="${PROJECT_ID}"

rm -f /tmp/vigilsite-catalog.sqlite /tmp/vigilsite-catalog.sqlite.gz
```

---

## 4. Build Container & Deploy to Cloud Run

Replace `FOUNDER_EMAIL` with your allowlisted corporate email address (required in `ENV=prod`; `/admin` fails closed if empty):

```bash
export IMAGE_URI="${REGION}-docker.pkg.dev/${PROJECT_ID}/${SERVICE_NAME}/app:$(git rev-parse --short HEAD)"
export FOUNDER_EMAIL="lucien@vigilsite.com"
# Pre-launch restriction (set to "" when opening app.vigilsite.com publicly)
export ALLOWED_LOGIN_DOMAINS="vigilsite.com"

gcloud builds submit \
  --tag "${IMAGE_URI}" \
  --project="${PROJECT_ID}"

gcloud run deploy "${SERVICE_NAME}" \
  --image "${IMAGE_URI}" \
  --region "${REGION}" \
  --project="${PROJECT_ID}" \
  --service-account "${SA_EMAIL}" \
  --allow-unauthenticated \
  --no-default-url \
  --min-instances 0 \
  --max-instances 3 \
  --cpu 1 \
  --memory 2Gi \
  --concurrency 40 \
  --timeout 30 \
  --set-env-vars "ENV=prod,APP_BASE_URL=https://app.vigilsite.com,TENANT_BACKEND=firestore,EMAIL_BACKEND=resend,GCP_PROJECT_ID=${PROJECT_ID},FIRESTORE_DATABASE=(default),CATALOG_GCS_BUCKET=${BUCKET_NAME},CATALOG_GCS_OBJECT=catalog/catalog.sqlite.gz,CATALOG_REFRESH_INTERVAL_SECONDS=900,PDF_MIRROR_ENABLED=true,MAX_DAILY_DIGEST_EMAILS=60,RESEND_FROM_EMAIL=VigilSite <noreply@auth.vigilsite.com>,FOUNDER_ADMIN_EMAILS=${FOUNDER_EMAIL},ALLOWED_LOGIN_DOMAINS=${ALLOWED_LOGIN_DOMAINS},DEV_INSECURE_COOKIE=false,RATE_LIMIT_ENABLED=true" \
  --set-secrets "SESSION_HMAC_KEY=vigilsite-session-hmac-key:latest,CSRF_SECRET=vigilsite-csrf-secret:latest,CF_ORIGIN_SECRET=vigilsite-cf-origin-secret:latest,RESEND_API_KEY=vigilsite-resend-api-key:latest"
```

*(`2Gi` RAM provides headroom for the ~260 MiB decompressed national SQLite catalog in `/tmp` plus atomic hot-reload swaps. Keep the default `.run.app` URL enabled on initial bootstrap only until `app.vigilsite.com` TLS reaches `Ready: True`, then enforce `--no-default-url`.)*

### 4.1 Lot 4B Public Go-Live Switch (Founder-Gated)

> **Prerequisite:** Complete the 4 LCEN publisher fields (`[À compléter avant ouverture publique]`) in `sample/sandbox/mentions-legales.html` and push to `main` **before** opening public corporate registrations.

Once `/mentions-legales` is live with the publisher identity, lift the pre-launch domain lock with a single zero-rebuild Cloud Run command:

```bash
gcloud run services update "${SERVICE_NAME}" \
  --region "${REGION}" \
  --project="${PROJECT_ID}" \
  --update-env-vars "ALLOWED_LOGIN_DOMAINS="
```

---

## 5. Custom Domain Mapping, Cloudflare Proxy & Resend DNS

1. **Map `app.vigilsite.com` on Cloud Run:**
   ```bash
   gcloud beta run domain-mappings create \
     --service "${SERVICE_NAME}" \
     --domain "app.vigilsite.com" \
     --region "${REGION}" \
     --project="${PROJECT_ID}"
   ```
2. **Cloudflare DNS, TLS & Lock Down Default URL:**
   - Point `app.vigilsite.com` (`CNAME` to `ghs.googlehosted.com` as reported by `domain-mappings describe`) initially in **DNS only (grey cloud)** until Google-managed SSL certificate provisioning finishes (`Ready: True`), then switch to **Proxied (orange cloud)** with SSL/TLS mode **Full (Strict)** and **Always Use HTTPS**.
   - Once `https://app.vigilsite.com/healthz` returns `200 OK`, disable the direct `.run.app` endpoint:
     ```bash
     gcloud run services update "${SERVICE_NAME}" \
       --no-default-url \
       --region "${REGION}" \
       --project="${PROJECT_ID}"
     ```
   - Configure a **Cloudflare Transform Rule (Modify Request Header)** scoped to `Hostname equals app.vigilsite.com` that sets static header **`X-VigilSite-Origin-Secret`** to the exact secret value stored in `vigilsite-cf-origin-secret`. In `ENV=prod`, `vigilsite-app` accepts `CF-Connecting-IP` **only** when `X-VigilSite-Origin-Secret` matches `CF_ORIGIN_SECRET` in constant time (falling back to the rightmost Google Front End `X-Forwarded-For` IP otherwise), preventing direct-to-origin IP spoofing alongside `--no-default-url`.
3. **Resend Transactional Email (`vigilsite.com`):**
   - Configure SPF, DKIM, and DMARC records provided by Resend for `vigilsite.com` so Magic Links land cleanly in corporate inboxes.

---

## 6. Post-Deployment Verification, Monitoring & Budget Guardrails

```bash
# 1. Verify catalog readiness and strict HTTP security headers via /health
#    (/health mirrors /healthz while avoiding GFE reserved-path interception)
curl -si https://app.vigilsite.com/health

# Expected:
# HTTP/2 200
# content-security-policy: default-src 'self'; script-src 'self'; style-src 'self'; ...
# strict-transport-security: max-age=31536000; includeSubDomains
# x-frame-options: DENY
# x-content-type-options: nosniff
# cache-control: no-store
# {"status":"ok","catalog_ready":true}

# 2. Verify HEAD support, unauthenticated redirect, and /admin fail-closed guard
curl -sI https://app.vigilsite.com/connexion | head -n 10
curl -si https://app.vigilsite.com/ | head -n 10
curl -si https://app.vigilsite.com/admin | head -n 10
```

### 6.1 Cloud Monitoring Uptime Check (`https://app.vigilsite.com/health`)

```bash
gcloud monitoring uptime create "vigilsite-app-health" \
  --resource-type="uptime-url" \
  --resource-labels="host=app.vigilsite.com,project_id=${PROJECT_ID}" \
  --protocol="https" \
  --path="/health" \
  --request-method="get" \
  --status-codes="200" \
  --matcher-type="contains-string" \
  --matcher-content='"catalog_ready":true' \
  --period=5 \
  --timeout=10 \
  --validate-ssl=true \
  --project="${PROJECT_ID}"
```

- **Monthly Budget Target (`< 10 EUR/mo`):** Cloud Run (`min-instances=0`, generous free tier: 2M requests/mo), Firestore Native (`eur3` permanent free tier: 1 GiB, 50k reads/day, 20k writes/day, `deleteProtection` free), GCS (`< 5 GB` catalog + Scope S1 PDF mirror: `~0.09 USD/mo` Yr 1), Resend free tier (`3,000` emails/mo, `100/day` guarded by `MAX_DAILY_DIGEST_EMAILS=60`), Cloudflare DNS/WAF free tier, Cloud Scheduler (`4` jobs: `3` free + `1` paid ≈ `0.10 USD/mo`), Cloud Run Jobs (`~0.15 USD/mo`), Cloud Monitoring uptime checks (free tier), and Vertex AI `gemini-helium` (`LOW` OCR + `MINIMAL` event-driven syntheses ≈ `~3.80–4.30 USD/mo`) -> **`~4.50–5.30 EUR/mo`** during Canary validation.

---

## 7. Daily Géorisques PDF Mirror & Gemini Helium OCR Pipeline (`vigilsite-sync-job`)

The daily sync runs in an isolated Cloud Run Job (`Dockerfile.job` with `poppler-utils`) under a dedicated service account **`vigilsite-sync-sa@marble-fund.iam.gserviceaccount.com`**. It uses **Vertex AI IAM/ADC** (`roles/aiplatform.user`) against `locations/global` model **`gemini-helium`** (`thinkingLevel=LOW` for OCR, `thinkingLevel=MINIMAL` for Option-A event-fingerprinted site syntheses) — **zero static Gemini API keys in Secret Manager**.

### 7.1 Provision Dedicated Sync Service Account

```bash
export SYNC_SA_NAME="vigilsite-sync-sa"
export SYNC_SA_EMAIL="${SYNC_SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"

gcloud iam service-accounts create "${SYNC_SA_NAME}" \
  --display-name="VigilSite Daily Georisques Sync & OCR Job" \
  --project="${PROJECT_ID}"

# Bucket-scoped GCS object read/write strictly on gs://vigilsite-lakehouse
gcloud storage buckets add-iam-policy-binding "gs://${BUCKET_NAME}" \
  --member="serviceAccount:${SYNC_SA_EMAIL}" \
  --role="roles/storage.objectAdmin"

# Vertex AI user permission for gemini-helium (locations/global) via IAM/ADC
gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
  --member="serviceAccount:${SYNC_SA_EMAIL}" \
  --role="roles/aiplatform.user" \
  --condition=None

# Allow Cloud Scheduler OIDC caller (same SA) to invoke vigilsite-sync-job
gcloud run jobs add-iam-policy-binding vigilsite-sync-job \
  --region="${REGION}" \
  --project="${PROJECT_ID}" \
  --member="serviceAccount:${SYNC_SA_EMAIL}" \
  --role="roles/run.invoker"
```

### 7.2 Build `Dockerfile.job` & Create Cloud Run Job

```bash
export JOB_IMAGE_URI="${REGION}-docker.pkg.dev/${PROJECT_ID}/${SERVICE_NAME}/sync-job:$(git rev-parse --short HEAD)"

gcloud builds submit \
  --config - \
  --project="${PROJECT_ID}" <<EOF
steps:
  - name: gcr.io/cloud-builders/docker
    args: ["build", "-f", "Dockerfile.job", "-t", "${JOB_IMAGE_URI}", "."]
images:
  - "${JOB_IMAGE_URI}"
EOF

gcloud run jobs deploy vigilsite-sync-job \
  --image "${JOB_IMAGE_URI}" \
  --region "${REGION}" \
  --project="${PROJECT_ID}" \
  --service-account "${SYNC_SA_EMAIL}" \
  --cpu 1 \
  --memory 1Gi \
  --task-timeout 1800 \
  --max-retries 1 \
  --set-env-vars "GCP_PROJECT_ID=${PROJECT_ID},CATALOG_GCS_BUCKET=${BUCKET_NAME},VERTEX_LOCATION=global,GEMINI_MODEL=gemini-helium,GEMINI_THINKING_LEVEL=LOW,GEMINI_SUMMARY_THINKING_LEVEL=MINIMAL,GEMINI_ENDPOINT_MODE=vertex-adc,MIRROR_SCOPE=s1,MAX_OCR_COST_USD=2.0,MAX_SUMMARY_CALLS=100"
```

### 7.3 Schedule Daily Incremental Sync & Weekly Full Reconciliation

```bash
# Daily incremental dateMaj=J-3 crawl (05:30 Europe/Paris)
gcloud scheduler jobs create http vigilsite-daily-sync \
  --location "${REGION}" \
  --project="${PROJECT_ID}" \
  --schedule "30 5 * * *" \
  --time-zone "Europe/Paris" \
  --uri "https://${REGION}-run.googleapis.com/apis/run.googleapis.com/v1/namespaces/${PROJECT_ID}/jobs/vigilsite-sync-job:run" \
  --http-method POST \
  --oauth-service-account-email "${SYNC_SA_EMAIL}" \
  --oauth-token-scope "https://www.googleapis.com/auth/cloud-platform"

# Weekly full A+E reconciliation (Sunday 03:00 Europe/Paris)
gcloud scheduler jobs create http vigilsite-weekly-reconcile \
  --location "${REGION}" \
  --project="${PROJECT_ID}" \
  --schedule "0 3 * * 0" \
  --time-zone "Europe/Paris" \
  --uri "https://${REGION}-run.googleapis.com/apis/run.googleapis.com/v1/namespaces/${PROJECT_ID}/jobs/vigilsite-sync-job:run" \
  --http-method POST \
  --headers "Content-Type=application/json" \
  --message-body '{"overrides":{"containerOverrides":[{"args":["--mode","reconcile","--max-cost-usd","3.0","--max-summary-calls","150"]}]}}' \
  --oauth-service-account-email "${SYNC_SA_EMAIL}" \
  --oauth-token-scope "https://www.googleapis.com/auth/cloud-platform"
```

---

## 8. Scheduled Email Digest & Founder Rollup Pipeline (`vigilsite-digest-job`)

Scheduled ICPE monitoring digests (`python -m vigilsite.pipeline.digest_dispatcher`) run as a Cloud Run Job reusing the production `vigilsite-app` container image under a dedicated least-privilege service account **`vigilsite-digest-sa@marble-fund.iam.gserviceaccount.com`**. Atomic idempotency is tracked in Firestore collection `digest_deliveries`, and outbound Resend traffic is capped at `MAX_DAILY_DIGEST_EMAILS=60` (preserving `>= 40` emails/day for interactive Magic Links on Resend Free).

### 8.1 Provision Dedicated Digest Service Account

```bash
export DIGEST_SA_NAME="vigilsite-digest-sa"
export DIGEST_SA_EMAIL="${DIGEST_SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"

gcloud iam service-accounts create "${DIGEST_SA_NAME}" \
  --display-name="VigilSite Scheduled Email Digest Job" \
  --project="${PROJECT_ID}"

# Firestore Native read/write (workspaces, watchlists, digest_deliveries, canary_requests)
gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
  --member="serviceAccount:${DIGEST_SA_EMAIL}" \
  --role="roles/datastore.user" \
  --condition=None

# Read-only access to the pre-indexed SQLite catalog bucket
gcloud storage buckets add-iam-policy-binding "gs://${BUCKET_NAME}" \
  --member="serviceAccount:${DIGEST_SA_EMAIL}" \
  --role="roles/storage.objectViewer"

# Secret access: Resend key + fail-closed Settings(env="prod") crypto keys
# (vigilsite-cf-origin-secret is intentionally excluded)
for secret_name in vigilsite-resend-api-key vigilsite-session-hmac-key vigilsite-csrf-secret; do
  gcloud secrets add-iam-policy-binding "${secret_name}" \
    --member="serviceAccount:${DIGEST_SA_EMAIL}" \
    --role="roles/secretmanager.secretAccessor" \
    --project="${PROJECT_ID}"
done
```

### 8.2 Deploy `vigilsite-digest-job` & Grant Invoker Role

```bash
gcloud run jobs deploy vigilsite-digest-job \
  --image "${IMAGE_URI}" \
  --region "${REGION}" \
  --project="${PROJECT_ID}" \
  --service-account "${DIGEST_SA_EMAIL}" \
  --command "python" \
  --args "-m,vigilsite.pipeline.digest_dispatcher,--cadence,weekly" \
  --cpu 1 \
  --memory 2Gi \
  --task-timeout 600s \
  --max-retries 1 \
  --set-env-vars "ENV=prod,APP_BASE_URL=https://app.vigilsite.com,TENANT_BACKEND=firestore,EMAIL_BACKEND=resend,GCP_PROJECT_ID=${PROJECT_ID},FIRESTORE_DATABASE=(default),CATALOG_GCS_BUCKET=${BUCKET_NAME},CATALOG_GCS_OBJECT=catalog/catalog.sqlite.gz,MAX_DAILY_DIGEST_EMAILS=60,RESEND_FROM_EMAIL=VigilSite <noreply@auth.vigilsite.com>,FOUNDER_ADMIN_EMAILS=${FOUNDER_EMAIL},DEV_INSECURE_COOKIE=false" \
  --set-secrets "SESSION_HMAC_KEY=vigilsite-session-hmac-key:latest,CSRF_SECRET=vigilsite-csrf-secret:latest,RESEND_API_KEY=vigilsite-resend-api-key:latest"

gcloud run jobs add-iam-policy-binding vigilsite-digest-job \
  --region="${REGION}" \
  --project="${PROJECT_ID}" \
  --member="serviceAccount:${DIGEST_SA_EMAIL}" \
  --role="roles/run.invoker"
```

### 8.3 Schedule Weekly & Daily Digest Jobs (`Europe/Paris`)

Cloud Scheduler invokes the Cloud Run Admin `:run` endpoint with an OAuth2 token (`cloud-platform` scope) scoped to `vigilsite-digest-sa`:

```bash
# Weekly digest for all active weekly workspaces (Monday 08:00 Europe/Paris)
gcloud scheduler jobs create http vigilsite-weekly-digest \
  --location "${REGION}" \
  --project="${PROJECT_ID}" \
  --schedule "0 8 * * 1" \
  --time-zone "Europe/Paris" \
  --uri "https://${REGION}-run.googleapis.com/apis/run.googleapis.com/v1/namespaces/${PROJECT_ID}/jobs/vigilsite-digest-job:run" \
  --http-method POST \
  --headers "Content-Type=application/json" \
  --message-body '{"overrides":{"containerOverrides":[{"args":["-m","vigilsite.pipeline.digest_dispatcher","--cadence","weekly"]}]}}' \
  --oauth-service-account-email "${DIGEST_SA_EMAIL}" \
  --oauth-token-scope "https://www.googleapis.com/auth/cloud-platform"

# Daily alert digest for paid daily workspaces + 24h founder Canary rollup (Mon-Fri 07:30 Europe/Paris)
gcloud scheduler jobs create http vigilsite-daily-digest \
  --location "${REGION}" \
  --project="${PROJECT_ID}" \
  --schedule "30 7 * * 1-5" \
  --time-zone "Europe/Paris" \
  --uri "https://${REGION}-run.googleapis.com/apis/run.googleapis.com/v1/namespaces/${PROJECT_ID}/jobs/vigilsite-digest-job:run" \
  --http-method POST \
  --headers "Content-Type=application/json" \
  --message-body '{"overrides":{"containerOverrides":[{"args":["-m","vigilsite.pipeline.digest_dispatcher","--cadence","daily","--founder-rollup"]}]}}' \
  --oauth-service-account-email "${DIGEST_SA_EMAIL}" \
  --oauth-token-scope "https://www.googleapis.com/auth/cloud-platform"
```

### 8.4 Non-Destructive Dry-Run Verification

```bash
gcloud run jobs execute vigilsite-digest-job \
  --region "${REGION}" \
  --project="${PROJECT_ID}" \
  --args="-m,vigilsite.pipeline.digest_dispatcher,--cadence,weekly,--founder-rollup,--dry-run" \
  --wait
```
