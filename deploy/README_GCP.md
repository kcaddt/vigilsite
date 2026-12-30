# VigilSite (`app.vigilsite.com`) — GCP Canary Deployment Runbook

Deploy the VigilSite authenticated portal (Option A: FastAPI + Jinja2 + Firestore Native + read-only SQLite FTS5) in GCP project **`marble-fund`**, region **`europe-west1`**, with all resources strictly prefixed **`vigilsite-*`** and total Canary operating cost capped under **`10 EUR/mo`**.

---

## 1. Architecture & Resource Inventory (`marble-fund`)

| Component | Resource Name | Region / Tier | Notes |
|---|---|---|---|
| Container registry | `vigilsite-app` (Artifact Registry) | `europe-west1` | Stores immutable container images |
| Runtime service | `vigilsite-app` (Cloud Run) | `europe-west1` (`min-instances=0`) | `2Gi` RAM, `1` vCPU, `--no-default-url`, `/health` probe, non-root user |
| Runtime identity | `vigilsite-app-sa@marble-fund.iam.gserviceaccount.com` | Project IAM | Least-privilege Firestore + GCS RO + 4 secrets |
| Digest job | `vigilsite-digest-job` (Cloud Run Job) | `europe-west1` | `2Gi` RAM, `1` vCPU, `600s` timeout, `--max-retries=1` (also runs `--founder-outbound`) |
| Digest identity | `vigilsite-digest-sa@marble-fund.iam.gserviceaccount.com` | Project IAM | Least-privilege Firestore + GCS RO + 3 secrets + `run.invoker` |
| Digest schedulers | `vigilsite-weekly-digest`, `vigilsite-daily-digest` | `europe-west1` (`Europe/Paris`) | Weekly Mon `07:50` (with `--founder-outbound`) or `08:00`, Daily Mon–Fri `07:30` (with founder rollup) |
| Multi-tenant DB | Firestore Native `(default)` | `eur3` (Permanent Free Tier) | Tenant state + founder `outbound_*` collections, atomic transactions, native TTL, `deleteProtection` enabled |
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
for collection in magic_tokens sessions swap_events product_events; do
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

- **Monthly Budget Target (`< 10 EUR/mo`):** Cloud Run (`min-instances=0`, generous free tier: 2M requests/mo), Firestore Native (`eur3` permanent free tier: 1 GiB, 50k reads/day, 20k writes/day, `deleteProtection` free — including founder `outbound_*` collections), GCS (`< 5 GB` catalog + Scope S1 PDF mirror: `~0.09 USD/mo` Yr 1), Resend free tier (`3,000` emails/mo, `100/day` guarded by `MAX_DAILY_DIGEST_EMAILS=60` + 1 weekly founder outbound briefing), Cloudflare DNS/WAF free tier (+ passive DoH MX queries), Cloud Scheduler (`4` jobs when `--founder-outbound` is chained into `vigilsite-weekly-digest`: `3` free + `1` paid ≈ `0.10 USD/mo`; optional 5th standalone job adds `~0.10 USD/mo`), Cloud Run Jobs (`~0.15 USD/mo`), Cloud Monitoring uptime checks (free tier), and Vertex AI `gemini-helium` (`LOW` OCR + `MINIMAL` event-driven syntheses ≈ `~3.80–4.30 USD/mo`) -> **`~4.50–5.30 EUR/mo`** during Canary validation (**`0 EUR/mo`** incremental cost for Automated Founder Outbound when chained).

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

---

## 9. Automated Founder Outbound Engine (`--founder-outbound` & `/admin/outbound`)

The weekly founder outbound preparation pipeline (`src/vigilsite/outbound/`) runs inside the **existing** `vigilsite-digest-job` Cloud Run Job (`--founder-outbound`) and surfaces its private review cockpit on **`app.vigilsite.com/admin/outbound`** (`require_founder_admin` + `require_csrf`, `X-Robots-Tag: noindex, nofollow`, `Cache-Control: no-store`). Zero new GCP services, IAM bindings, Secret Manager entries, or Python dependencies are required (`vigilsite-app-sa` and `vigilsite-digest-sa` already hold `roles/datastore.user`, GCS `roles/storage.objectViewer`, and `FOUNDER_ADMIN_EMAILS`).

### 9.1 Firestore Collections, Resend Safety Guard & `0 EUR/mo` Budget Reconciliation

- **Firestore Native Collections (`eur3` Permanent Free Tier, Zero Custom Composite Indexes):**
  - `outbound_leads/{lead_id}` (`lead_id` = 16-hex SHA-256 of `site_id:act_date`): scored ICPE signal, pre-linted French drafts, MX gateway, workflow status, send timestamps, `next_followup_date`, and founder notes.
  - `outbound_accounts/{account_id}` (`account_id` = `acct_<12-hex sha256(normalized_domain)>`): curated corporate target accounts for Angle B/C weekly rotation, with optional Firestore-only contact fields (`contact_name`, `contact_email`, `contact_linkedin_url` — strictly private in Firestore and never committed to Git; `@` remains rejected in `company_name`, `domain`, `target_role`, and `contact_name`).
  - `outbound_state/weekly_cursor`: deduplicated `emitted_urls` list and `last_run_date`.
  - `outbound_dinum_cache/{siren}`: 30-day cached zero-PII DINUM corporate profiles keyed by 9-digit SIREN.
  - Existing `digest_deliveries` collection tracks weekly briefing idempotency under key `founder:outbound:<YYYY-Www>` (`workspace_id="__founder__"`, `cadence="founder_outbound"`), transitioning to `"sent"` on success or `"failed"` on any post-claim exception.
- **Hard Resend Fail-Closed Founder Allowlist (`FOUNDER_ADMIN_EMAILS`):**
  - Resend's Acceptable Use Policy strictly prohibits cold outreach. `OutboundService.run_weekly_pipeline()`, `run_founder_outbound_dispatch()`, and `EmailSender.send_founder_outbound_briefing()` (enforced identically in `ResendEmailSender` and `MemoryEmailSender`) verify `recipient_email` against `settings.founder_admin_email_set` (`FOUNDER_ADMIN_EMAILS`) and fail closed with `OutboundPolicyError` before any HTTP call or mutation if the allowlist is empty or the recipient is not allowlisted.
  - Resend delivers **only** the weekly internal founder briefing; all prospect outreach remains strictly human-in-the-loop via Google Workspace (`mailto:` / clipboard copy) or LinkedIn.
- **Incremental Infra Budget Reconciliation (`0 EUR/mo` When Chained):**

| Outbound Component | Reuse / Tier | Incremental Cost |
|---|---|---|
| Weekly execution runtime | Existing `vigilsite-digest-job` image (`--founder-outbound`) reusing `/tmp` `catalog.sqlite` | `0 EUR/mo` |
| OCR & signal metadata | Pre-extracted `gemini-helium` columns inside `gs://vigilsite-lakehouse/catalog/catalog.sqlite.gz` | `0 EUR/mo` |
| Enrichment & MX audit | DINUM open API (`<= 4.5 req/s`, 30d cache) + passive Cloudflare DoH JSON (`httpx`) | `0 EUR/mo` |
| State & leads storage | Firestore Native `eur3` free tier (`< 100` docs/mo vs `50k` reads/d, `20k` writes/d) | `0 EUR/mo` |
| Founder briefing email | 1 email/week strictly to `FOUNDER_ADMIN_EMAILS` inside Resend Free (`3,000`/mo) | `0 EUR/mo` |
| Cloud Scheduler trigger | Option A: chained onto `vigilsite-weekly-digest` (`4` jobs total) / Option B: standalone 5th job | `0 EUR/mo` (or `~0.10 USD/mo` standalone) |

### 9.2 Deploy Updated Image & Schedule Monday `07:50 Europe/Paris` Execution

After rebuilding and deploying the updated container image to both `vigilsite-app` (Section 4) and `vigilsite-digest-job` (Section 8.2), configure the Monday `07:50 Europe/Paris` Cloud Scheduler trigger in project **`marble-fund`**, region **`europe-west1`**.

**Option A (Recommended — `0 EUR/mo` incremental Cloud Scheduler cost):** chain `--founder-outbound` into the existing `vigilsite-weekly-digest` trigger so one container run downloads `catalog.sqlite.gz` once, dispatches weekly workspace digests, and prepares the founder outbound briefing:

```bash
gcloud scheduler jobs update http vigilsite-weekly-digest \
  --location "${REGION}" \
  --project="${PROJECT_ID}" \
  --schedule "50 7 * * 1" \
  --time-zone "Europe/Paris" \
  --update-headers "Content-Type=application/json" \
  --message-body '{"overrides":{"containerOverrides":[{"args":["-m","vigilsite.pipeline.digest_dispatcher","--cadence","weekly","--founder-outbound"]}]}}'
```

**Option B (Standalone — `~0.10 USD/mo`):** create a dedicated `vigilsite-founder-outbound` scheduler targeting the same `vigilsite-digest-job` if you prefer to decouple the founder briefing (`07:50`) from customer weekly digests (`08:00`):

```bash
gcloud scheduler jobs create http vigilsite-founder-outbound \
  --location "${REGION}" \
  --project="${PROJECT_ID}" \
  --schedule "50 7 * * 1" \
  --time-zone "Europe/Paris" \
  --uri "https://${REGION}-run.googleapis.com/apis/run.googleapis.com/v1/namespaces/${PROJECT_ID}/jobs/vigilsite-digest-job:run" \
  --http-method POST \
  --headers "Content-Type=application/json" \
  --message-body '{"overrides":{"containerOverrides":[{"args":["-m","vigilsite.pipeline.digest_dispatcher","--founder-outbound"]}]}}' \
  --oauth-service-account-email "${DIGEST_SA_EMAIL}" \
  --oauth-token-scope "https://www.googleapis.com/auth/cloud-platform"
```

**Non-Destructive Cloud Run Job Dry-Run Verification:**

```bash
gcloud run jobs execute vigilsite-digest-job \
  --region "${REGION}" \
  --project="${PROJECT_ID}" \
  --args="-m,vigilsite.pipeline.digest_dispatcher,--founder-outbound,--dry-run" \
  --wait
```

*(Append `--outbound-offline` to `--args` to skip live DINUM and Cloudflare DoH MX network requests during isolated dry-runs.)*

### 9.3 Local CLI Commands (`vigilsite.outbound.cli`)

Run local dry-runs or inspect prepared leads against a compiled SQLite catalog without mutating Firestore or sending emails:

```bash
# Dry-run preview (writes non-PII summary & lead JSONs into gitignored data/)
PYTHONPATH=src uv run python -m vigilsite.outbound.cli run \
  --input data/founder_digest/catalog.sqlite.gz \
  --run-date 2026-12-29 \
  --dry-run \
  --output-dir data/founder_digest/preview
```

Supported `run` flags: `--input <catalog.sqlite[.gz]>` (required), `--run-date YYYY-MM-DD`, `--dry-run`, `--send-founder-email` (strictly allowlisted to `FOUNDER_ADMIN_EMAILS`), `--offline` (skip live DINUM/DoH calls), `--backend memory|firestore`, and `--output-dir <path>`.

Seed curated Angle B/C corporate target accounts from a **local gitignored CSV** (Option 3A — never commit target lists or personal emails to Git):

```bash
# CSV header (',' or ';' delimited; 4-column CSVs remain 100% compatible):
# Required: company_name,domain,archetype,target_role
# Optional (strictly Firestore-only — NEVER commit prospect CSVs to Git):
#   status (ACTIVE, PAUSED, CONVERTED, DO_NOT_CONTACT; default ACTIVE)
#   contact_name (<= 120 chars, no '@' or control chars)
#   contact_email (validated lowercase email; pre-fills mailto: only, never copy/stdout)
#   contact_linkedin_url (strict https://linkedin.com or https://*.linkedin.com URL)
# Example row: Horizon SSP,example.com,SSP,Directeur Technique SSP
# Valid archetypes: SSP, INSURANCE_BROKER, REIT_LOGISTICS, EHS_ESG_SAAS, ENV_LAW, OTHER

# Validate first without writing:
PYTHONPATH=src uv run python -m vigilsite.outbound.cli seed-accounts \
  --csv data/private_accounts.csv \
  --backend firestore \
  --dry-run

# Upsert into Firestore outbound_accounts (idempotent by deterministic account_id):
PYTHONPATH=src uv run python -m vigilsite.outbound.cli seed-accounts \
  --csv data/private_accounts.csv \
  --backend firestore
```

Supported `seed-accounts` flags: `--csv <path>` (required), `--backend memory|firestore`, `--offline` (skip live Cloudflare DoH MX lookups), and `--dry-run`.

### 9.4 10-Minute Monday Founder Outbound Runbook

1. **Review the Monday `07:50` Resend Briefing** delivered strictly to `FOUNDER_ADMIN_EMAILS`: scan newly scored `linter_v7`-verified leads and due `J+4` / `J+10` follow-ups.
2. **Open `https://app.vigilsite.com/admin/outbound`**: work top-to-bottom across `File d'envoi` (`NEW` leads), `Relances dues` (`SENT_T1` / `SENT_R1` due today or overdue), and `Comptes cibles` (manage Angle B/C rotation accounts).
3. **Verify Safety & Deliverability Badges Before Sending**:
   - Check any **`operator_mismatch`** warning banner (where Géorisques current operator differs from the DINUM legacy SIRET entity, such as historical `CARTOL INDUSTRIE` / `0007201587` vs closed `HEULIEZ SAS`) and click the official Géorisques PDF link to confirm the active operator.
   - Check the **MX gateway badge**: `MAILINBLACK`, `PROOFPOINT`, or `MIMECAST` indicates `LINKEDIN_FIRST` (avoid cold email friction); `GOOGLE` or `MICROSOFT_365` indicates `EMAIL_OR_LINKEDIN`.
   - Treat any **`[INTERNE — NE PAS PUBLIER]`** named consultancy notice strictly as internal context — never cite a private consultancy in prospect-facing messages (`linter_v7` automatically blocks leakage).
4. **Execute Human-in-the-Loop Outreach (Never via Resend)**:
   - **Email:** click `Ouvrir mailto` or `Copier l'objet` + `Copier l'email T1` and send manually from your Google Workspace inbox.
   - **LinkedIn:** click `Recherche LinkedIn ↗` to open the pre-targeted decision-maker search, then click `Copier le DM LinkedIn` and send manually.
5. **Update Lead Status for Automatic Follow-Up Queuing**:
   - Click **`Marquer T1 envoyé (+4j)`** (`SENT_T1`) -> records `sent_t1_at` and automatically schedules `next_followup_date = today + 4 days` (`Europe/Paris`) so the lead surfaces in `Relances dues` and the next briefing.
   - After sending the `J+4` PLG follow-up, click **`Marquer R1 envoyé (+6j)`** (`SENT_R1`) -> schedules the `J+10` breakup (`+6 days`).
   - Close completed threads with **`Répondu`** (`REPLIED`), **`Converti`** (`CONVERTED`), or **`Ignorer`** (`DISMISSED`) (each clears `next_followup_date`), or hard-delete a record for RGPD hygiene via **`Supprimer`**.
6. **Closed-Loop Auto-Suppression on `SIGNUP_PRO`**: whenever a prospect activates a non-freemail corporate workspace on `app.vigilsite.com` (or triggers a `SIGNUP_PRO` Canary signal), the next weekly pipeline run automatically transitions all matching non-terminal leads to `SUPPRESSED_SIGNUP`, clears their `next_followup_date`, and excludes their domain (and subdomains) from future cold signals and account matching.
