"""Unit tests for PortfolioService and DigestService quotas, swaps, exports, and isolation."""

from __future__ import annotations

import secrets
from collections.abc import Sequence
from datetime import UTC, date, datetime, timedelta

import pytest

from vigilsite.domain.models import (
    AuditLogEntry,
    AuthenticatedContext,
    CanaryEventType,
    CanaryRequest,
    CanaryRequestStatus,
    CatalogMeta,
    DeadlineEntry,
    DiagnosticRunRecord,
    DigestFrequency,
    EnforcementStatusCode,
    MagicTokenRecord,
    MemberSpec,
    NonConformity,
    ProductEvent,
    SessionRecord,
    SiteDossier,
    SiteSummary,
    SwapEvent,
    User,
    WatchlistEntry,
    Workspace,
    WorkspaceMember,
    WorkspaceStatus,
)
from vigilsite.domain.tiers import TierCode
from vigilsite.exceptions import (
    ForbiddenError,
    NotFoundError,
    QuotaExceededError,
    SwapCapExceededError,
    ValidationError,
    WorkspaceSuspendedError,
)
from vigilsite.services.digest_service import DigestService
from vigilsite.services.portfolio_service import PortfolioService, sanitize_csv_cell

BASE_NOW = datetime(2026, 12, 23, 9, 0, 0, tzinfo=UTC)
REF_DATE = date(2026, 12, 23)
PDF_BASE = "https://www.georisques.gouv.fr/webappReport/ws/installations/document"


class FakeTenantRepository:
    """Minimal deterministic in-memory TenantRepository fake for unit tests."""

    def __init__(self) -> None:
        self.workspaces: dict[str, Workspace] = {}
        self.users: dict[str, User] = {}
        self.members: dict[str, list[WorkspaceMember]] = {}
        self.watchlists: dict[str, dict[str, WatchlistEntry]] = {}
        self.swaps: dict[str, list[SwapEvent]] = {}
        self.canary_requests: list[CanaryRequest] = []
        self.audit_logs: list[AuditLogEntry] = []
        self.sessions: dict[str, SessionRecord] = {}
        self.magic_tokens: dict[str, MagicTokenRecord] = {}

    def seed_workspace(
        self,
        workspace: Workspace,
        user: User,
        *,
        extra_members: Sequence[WorkspaceMember] = (),
    ) -> AuthenticatedContext:
        """Seed workspace, user, membership, and active session and return auth context."""
        self.workspaces[workspace.workspace_id] = workspace
        self.users[user.user_id] = user
        primary_member = WorkspaceMember(
            workspace_id=workspace.workspace_id,
            user_id=user.user_id,
            email_canonical=user.email_canonical,
            email_masked=user.email_masked,
            added_at=workspace.created_at,
        )
        self.members[workspace.workspace_id] = [primary_member, *extra_members]
        self.watchlists.setdefault(workspace.workspace_id, {})
        self.swaps.setdefault(workspace.workspace_id, [])
        session = SessionRecord(
            session_id_hash=secrets.token_hex(32),
            user_id=user.user_id,
            workspace_id=workspace.workspace_id,
            csrf_secret=secrets.token_urlsafe(16),
            created_at=BASE_NOW,
            expires_at=BASE_NOW + timedelta(days=14),
        )
        self.sessions[session.session_id_hash] = session
        return AuthenticatedContext(user=user, workspace=workspace, session=session)

    # --- Magic tokens & sessions ---
    def create_magic_token(self, token: MagicTokenRecord) -> None:
        self.magic_tokens[token.token_sha256] = token

    def get_magic_token(self, token_sha256: str) -> MagicTokenRecord | None:
        return self.magic_tokens.get(token_sha256)

    def consume_magic_token(self, token_sha256: str, *, now: datetime) -> MagicTokenRecord:
        raise NotImplementedError

    def create_session(self, session: SessionRecord) -> None:
        self.sessions[session.session_id_hash] = session

    def get_session(self, session_id_hash: str) -> SessionRecord | None:
        return self.sessions.get(session_id_hash)

    def touch_session(self, session_id_hash: str, *, new_expires_at: datetime) -> None:
        raise NotImplementedError

    def revoke_session(self, session_id_hash: str, *, now: datetime) -> None:
        sess = self.sessions.get(session_id_hash)
        if sess is not None and sess.revoked_at is None:
            self.sessions[session_id_hash] = sess.model_copy(update={"revoked_at": now})

    def revoke_user_sessions(
        self,
        user_id: str,
        *,
        workspace_id: str | None = None,
        now: datetime,
    ) -> int:
        count = 0
        for key, sess in list(self.sessions.items()):
            if sess.user_id == user_id and sess.revoked_at is None:
                if workspace_id is None or sess.workspace_id == workspace_id:
                    self.sessions[key] = sess.model_copy(update={"revoked_at": now})
                    count += 1
        return count

    def revoke_workspace_sessions(self, workspace_id: str, *, now: datetime) -> int:
        count = 0
        for key, sess in list(self.sessions.items()):
            if sess.workspace_id == workspace_id and sess.revoked_at is None:
                self.sessions[key] = sess.model_copy(update={"revoked_at": now})
                count += 1
        return count

    # --- Users, workspaces & members ---
    def get_user(self, user_id: str) -> User | None:
        return self.users.get(user_id)

    def get_user_by_email(self, email_canonical: str) -> User | None:
        for user in self.users.values():
            if user.email_canonical == email_canonical:
                return user
        return None

    def get_workspace(self, workspace_id: str) -> Workspace | None:
        return self.workspaces.get(workspace_id)

    def list_workspaces(self) -> list[Workspace]:
        return list(self.workspaces.values())

    def count_free_workspaces_for_domain(self, domain: str) -> int:
        return sum(
            1 for ws in self.workspaces.values() if ws.domain == domain and ws.tier == "free"
        )

    def get_membership_for_user(self, user_id: str) -> WorkspaceMember | None:
        for members in self.members.values():
            for member in members:
                if member.user_id == user_id:
                    return member
        return None

    def get_membership_by_email(self, email_canonical: str) -> WorkspaceMember | None:
        for members in self.members.values():
            for member in members:
                if member.email_canonical == email_canonical:
                    return member
        return None

    def list_workspace_members(self, workspace_id: str) -> list[WorkspaceMember]:
        return list(self.members.get(workspace_id, ()))

    def get_or_create_user_and_workspace(
        self,
        *,
        email_canonical: str,
        email_masked: str,
        domain: str,
        free_domain_cap: int = 2,
        now: datetime,
    ) -> tuple[User, Workspace, bool]:
        raise NotImplementedError

    def update_workspace_digest(
        self,
        workspace_id: str,
        *,
        digest_enabled: bool,
        digest_freq: DigestFrequency,
        now: datetime,
    ) -> Workspace:
        ws = self.workspaces.get(workspace_id)
        if ws is None:
            raise NotFoundError(f"Workspace '{workspace_id}' not found.")
        if ws.tier == "free" and digest_freq == "daily":
            raise ValidationError("Daily digest is disallowed on free workspaces.")
        updated = ws.model_copy(
            update={
                "digest_enabled": digest_enabled,
                "digest_freq": digest_freq,
                "updated_at": now,
            }
        )
        self.workspaces[workspace_id] = updated
        return updated

    # --- Watchlists & swaps ---
    def list_watchlist(self, workspace_id: str) -> list[WatchlistEntry]:
        return list(self.watchlists.get(workspace_id, {}).values())

    def get_watchlist_entry(self, workspace_id: str, site_id: str) -> WatchlistEntry | None:
        return self.watchlists.get(workspace_id, {}).get(site_id)

    def count_watchlist(self, workspace_id: str) -> int:
        return len(self.watchlists.get(workspace_id, {}))

    def count_watchlist_by_workspace(self) -> dict[str, int]:
        return {ws_id: len(entries) for ws_id, entries in self.watchlists.items()}

    def add_watchlist_entry_atomic(
        self,
        workspace_id: str,
        site_id: str,
        added_by_user_id: str,
        *,
        now: datetime,
    ) -> tuple[WatchlistEntry, int]:
        ws = self.workspaces.get(workspace_id)
        if ws is None:
            raise NotFoundError(f"Workspace '{workspace_id}' not found.")
        if not ws.is_active:
            raise WorkspaceSuspendedError(workspace_id)
        bucket = self.watchlists.setdefault(workspace_id, {})
        existing = bucket.get(site_id)
        if existing is not None:
            return existing, len(bucket)
        if len(bucket) >= ws.siret_limit:
            raise QuotaExceededError(ws.siret_limit, current=len(bucket))
        entry = WatchlistEntry(
            workspace_id=workspace_id,
            site_id=site_id,
            added_by_user_id=added_by_user_id,
            added_at=now,
        )
        bucket[site_id] = entry
        return entry, len(bucket)

    def add_watchlist_entries_atomic(
        self,
        workspace_id: str,
        site_ids: Sequence[str],
        added_by_user_id: str,
        *,
        now: datetime,
    ) -> tuple[list[WatchlistEntry], int]:
        ws = self.workspaces.get(workspace_id)
        if ws is None:
            raise NotFoundError(f"Workspace '{workspace_id}' not found.")
        if not ws.is_active:
            raise WorkspaceSuspendedError(workspace_id)
        bucket = self.watchlists.setdefault(workspace_id, {})
        new_ids = [sid for sid in site_ids if sid not in bucket]
        if len(bucket) + len(new_ids) > ws.siret_limit:
            raise QuotaExceededError(ws.siret_limit, current=len(bucket))
        added: list[WatchlistEntry] = []
        for sid in new_ids:
            entry = WatchlistEntry(
                workspace_id=workspace_id,
                site_id=sid,
                added_by_user_id=added_by_user_id,
                added_at=now,
            )
            bucket[sid] = entry
            added.append(entry)
        return added, len(bucket)

    def remove_watchlist_entry_atomic(
        self,
        workspace_id: str,
        site_id: str,
        *,
        swap_limit_30d: int | None,
        typo_grace_seconds: int,
        typo_grace_uses_per_window: int,
        window_days: int,
        now: datetime,
    ) -> SwapEvent:
        ws = self.workspaces.get(workspace_id)
        if ws is None:
            raise NotFoundError(f"Workspace '{workspace_id}' not found.")
        if not ws.is_active:
            raise WorkspaceSuspendedError(workspace_id)
        bucket = self.watchlists.setdefault(workspace_id, {})
        entry = bucket.get(site_id)
        if entry is None:
            raise NotFoundError(f"Site '{site_id}' is not watched.")

        window_start = now - timedelta(days=window_days)
        recent = [ev for ev in self.swaps.get(workspace_id, []) if ev.created_at >= window_start]
        grace_used = sum(1 for ev in recent if ev.is_typo_grace)
        swaps_used = sum(1 for ev in recent if not ev.is_typo_grace)
        elapsed_seconds = (now - entry.added_at).total_seconds()
        is_typo_grace = (
            elapsed_seconds <= typo_grace_seconds and grace_used < typo_grace_uses_per_window
        )

        if not is_typo_grace and swap_limit_30d is not None and swaps_used >= swap_limit_30d:
            raise SwapCapExceededError(swap_limit_30d, window_days=window_days)

        del bucket[site_id]
        event = SwapEvent(
            event_id=f"swp-{secrets.token_hex(6)}",
            workspace_id=workspace_id,
            site_id=site_id,
            is_typo_grace=is_typo_grace,
            created_at=now,
            expires_at=now + timedelta(days=window_days),
        )
        self.swaps.setdefault(workspace_id, []).append(event)
        return event

    def list_recent_swap_events(self, workspace_id: str, *, since: datetime) -> list[SwapEvent]:
        return [ev for ev in self.swaps.get(workspace_id, []) if ev.created_at >= since]

    # --- Canary & Audit ---
    def create_canary_request(self, request: CanaryRequest) -> CanaryRequest:
        self.canary_requests.append(request)
        return request

    def list_canary_requests(
        self,
        *,
        status: CanaryRequestStatus | None = None,
        event_type: CanaryEventType | None = None,
        workspace_id: str | None = None,
    ) -> list[CanaryRequest]:
        results = [
            req
            for req in self.canary_requests
            if (status is None or req.status == status)
            and (event_type is None or req.event_type == event_type)
            and (workspace_id is None or req.workspace_id == workspace_id)
        ]
        results.sort(key=lambda r: r.created_at, reverse=True)
        return results

    def get_canary_request(self, request_id: str) -> CanaryRequest | None:
        for req in self.canary_requests:
            if req.request_id == request_id:
                return req
        return None

    def update_canary_request_status(
        self,
        request_id: str,
        *,
        status: CanaryRequestStatus,
        now: datetime,
    ) -> CanaryRequest:
        for idx, req in enumerate(self.canary_requests):
            if req.request_id == request_id:
                updated = req.model_copy(update={"status": status, "updated_at": now})
                self.canary_requests[idx] = updated
                return updated
        raise NotFoundError(f"Canary request '{request_id}' not found.")

    def append_audit_log(self, entry: AuditLogEntry) -> None:
        self.audit_logs.append(entry)

    def list_audit_logs(
        self,
        *,
        workspace_id: str | None = None,
        limit: int = 100,
    ) -> list[AuditLogEntry]:
        entries = [
            e for e in self.audit_logs if workspace_id is None or e.workspace_id == workspace_id
        ]
        entries.sort(key=lambda e: e.created_at, reverse=True)
        return entries[:limit]

    def admin_approve_independent_request(
        self,
        request_id: str,
        *,
        workspace_name: str,
        email_canonical: str,
        email_masked: str,
        domain: str,
        now: datetime,
    ) -> tuple[CanaryRequest, Workspace, User, bool]:
        raise NotImplementedError

    def admin_update_workspace(
        self,
        workspace_id: str,
        *,
        tier: TierCode,
        siret_limit: int,
        member_limit: int,
        status: WorkspaceStatus,
        gate_j90_qualified: bool,
        internal_note: str,
        members: Sequence[MemberSpec] | None = None,
        now: datetime,
    ) -> tuple[Workspace, list[WorkspaceMember], int]:
        raise NotImplementedError

    def delete_free_workspace_atomic(self, workspace_id: str, *, now: datetime) -> int:
        ws = self.workspaces.get(workspace_id)
        if ws is None:
            raise NotFoundError(f"Workspace '{workspace_id}' not found.")
        if ws.tier != "free":
            raise ForbiddenError("Only free workspaces can be deleted via self-serve RGPD.")
        revoked = self.revoke_workspace_sessions(workspace_id, now=now)
        self.watchlists.pop(workspace_id, None)
        self.swaps.pop(workspace_id, None)
        self.members.pop(workspace_id, None)
        del self.workspaces[workspace_id]
        return revoked

    def create_diagnostic_run(self, run: DiagnosticRunRecord) -> None:
        runs: dict[str, DiagnosticRunRecord] = getattr(self, "diagnostic_runs", {})
        runs[run.run_id] = run
        self.diagnostic_runs = runs

    def list_diagnostic_runs(
        self, workspace_id: str, *, limit: int = 50
    ) -> list[DiagnosticRunRecord]:
        runs: dict[str, DiagnosticRunRecord] = getattr(self, "diagnostic_runs", {})
        matched = [r for r in runs.values() if r.workspace_id == workspace_id]
        matched.sort(key=lambda r: (r.created_at, r.run_id), reverse=True)
        return matched[:limit]

    def get_diagnostic_run(self, workspace_id: str, run_id: str) -> DiagnosticRunRecord | None:
        runs: dict[str, DiagnosticRunRecord] = getattr(self, "diagnostic_runs", {})
        run = runs.get(run_id)
        if run is None or run.workspace_id != workspace_id:
            return None
        return run

    def delete_diagnostic_run(self, workspace_id: str, run_id: str) -> None:
        runs: dict[str, DiagnosticRunRecord] = getattr(self, "diagnostic_runs", {})
        run = runs.get(run_id)
        if run is None or run.workspace_id != workspace_id:
            raise NotFoundError("Diagnostic run not found.")
        del runs[run_id]

    def append_product_event(self, event: ProductEvent) -> None:
        return None

    def list_product_events_since(
        self, *, since: datetime, limit: int = 5000
    ) -> list[ProductEvent]:
        return []

    def delete_workspace_product_events(self, workspace_id: str) -> int:
        return 0

    def claim_digest_delivery(
        self,
        delivery_key: str,
        *,
        workspace_id: str,
        cadence: str,
        period_key: str,
        recipient_count: int,
        now: datetime,
    ) -> bool:
        return True


class FakeCatalogRepository:
    """In-memory pre-indexed CatalogRepository fake (zero live OCR)."""

    def __init__(
        self,
        dossiers: Sequence[SiteDossier] = (),
        deadlines: Sequence[DeadlineEntry] = (),
    ) -> None:
        self.dossiers: dict[str, SiteDossier] = {d.site_id: d for d in dossiers}
        self.deadlines: list[DeadlineEntry] = list(deadlines)

    def get_meta(self) -> CatalogMeta:
        return CatalogMeta(synced_at=BASE_NOW, source_count=len(self.dossiers))

    def get_site_summary(self, site_id: str) -> SiteSummary | None:
        dossier = self.dossiers.get(site_id)
        return None if dossier is None else SiteSummary(**dossier.model_dump())

    def get_site_dossier(self, site_id: str) -> SiteDossier | None:
        return self.dossiers.get(site_id)

    def get_sites_by_ids(self, site_ids: Sequence[str]) -> list[SiteSummary]:
        return [
            SiteSummary(**self.dossiers[sid].model_dump())
            for sid in site_ids
            if sid in self.dossiers
        ]

    def get_dossiers_by_ids(self, site_ids: Sequence[str]) -> list[SiteDossier]:
        return [self.dossiers[sid] for sid in site_ids if sid in self.dossiers]

    def get_site_by_siret(self, siret: str) -> SiteSummary | None:
        for dossier in self.dossiers.values():
            if dossier.siret == siret:
                return SiteSummary(**dossier.model_dump())
        return None

    def get_sites_by_sirets(self, sirets: Sequence[str]) -> dict[str, SiteSummary]:
        target = set(sirets)
        return {
            dossier.siret: SiteSummary(**dossier.model_dump())
            for dossier in self.dossiers.values()
            if dossier.siret is not None and dossier.siret in target
        }

    def find_sites_by_siren(self, siren: str, *, limit: int = 25) -> list[SiteSummary]:
        matches = [
            SiteSummary(**dossier.model_dump())
            for dossier in self.dossiers.values()
            if dossier.siren == siren
        ]
        return matches[:limit]

    def find_sites_by_sirens(self, sirens: Sequence[str]) -> dict[str, list[SiteSummary]]:
        result: dict[str, list[SiteSummary]] = {}
        target = set(sirens)
        for dossier in self.dossiers.values():
            if dossier.siren is not None and dossier.siren in target:
                result.setdefault(dossier.siren, []).append(SiteSummary(**dossier.model_dump()))
        return result

    def search_sites(
        self,
        query: str,
        *,
        limit: int = 20,
        dept: str | None = None,
        status_code: EnforcementStatusCode | None = None,
    ) -> list[SiteSummary]:
        q = query.strip().lower()
        q_compact = q.replace(" ", "").replace(".", "").replace("-", "")
        results: list[SiteSummary] = []
        for dossier in self.dossiers.values():
            if dept is not None and dossier.dept != dept:
                continue
            if status_code is not None and dossier.status_code != status_code:
                continue
            hay = " ".join(
                [
                    dossier.site_id,
                    dossier.siret or "",
                    dossier.siren or "",
                    dossier.name,
                    dossier.city,
                    dossier.dept,
                    dossier.primary_category,
                ]
            ).lower()
            if not q or q in hay or (q_compact and dossier.siret and q_compact in dossier.siret):
                results.append(SiteSummary(**dossier.model_dump()))
        return results[:limit]

    def list_deadlines_for_sites(
        self,
        site_ids: Sequence[str],
        *,
        reference_date: date | None = None,
    ) -> list[DeadlineEntry]:
        allowed = set(site_ids)
        ref = reference_date or REF_DATE
        matched: list[DeadlineEntry] = []
        for entry in self.deadlines:
            if entry.site_id in allowed:
                days_rem = (entry.deadline_date - ref).days
                matched.append(
                    entry.model_copy(
                        update={"days_remaining": days_rem, "is_overdue": days_rem < 0}
                    )
                )
        matched.sort(key=lambda d: (d.deadline_date, not d.suspension_risk, d.site_name))
        return matched

    def site_exists(self, site_id: str) -> bool:
        return site_id in self.dossiers

    def resolve_site_pdf(self, site_id: str, doc_id: str) -> tuple[str, str] | None:
        dossier = self.dossiers.get(site_id)
        if dossier is None:
            return None
        if dossier.pdf_doc_id == doc_id and dossier.pdf_gcs_object:
            return (dossier.pdf_gcs_object, f"arrete-{site_id}.pdf")
        for ev in dossier.timeline:
            if ev.pdf_doc_id == doc_id and ev.pdf_gcs_object:
                return (ev.pdf_gcs_object, f"arrete-{site_id}-{ev.date.isoformat()}.pdf")
        return None

    def health_check(self) -> bool:
        return True


def _make_dossier(
    site_id: str,
    *,
    siret: str,
    name: str,
    dept: str = "59",
    city: str = "Lille",
    status_code: EnforcementStatusCode = "OPEN",
    status_label: str = "En cours",
    deadline_date: date | None = None,
    act_date: date | None = date(2026, 11, 10),
    suspension_risk: bool = False,
    primary_category: str = "FIRE_SAFETY",
    pdf_url: str | None = f"{PDF_BASE}/doc-1",
) -> SiteDossier:
    ncs: tuple[NonConformity, ...] = ()
    if primary_category:
        ncs = (
            NonConformity(
                category=primary_category,
                summary=f"Prescription for {name}",
                compliance_deadline_date=deadline_date,
                source_pdf_page=2,
            ),
        )
    return SiteDossier(
        site_id=site_id,
        siret=siret,
        siren=siret[:9],
        name=name,
        city=city,
        dept=dept,
        regime="AUTORISATION",
        seveso="NON_SEVESO",
        is_ied=True,
        dreal="DREAL HdF",
        act_date=act_date,
        status_code=status_code,
        status_label=status_label,
        deadline_date=deadline_date,
        suspension_risk=suspension_risk,
        primary_category=primary_category,
        pdf_url=pdf_url,
        non_conformities=ncs,
    )


def _make_workspace(
    workspace_id: str,
    *,
    tier: TierCode = "free",
    siret_limit: int = 5,
    member_limit: int = 1,
    status: WorkspaceStatus = "active",
    digest_freq: DigestFrequency = "weekly",
) -> Workspace:
    return Workspace(
        workspace_id=workspace_id,
        name=f"Workspace {workspace_id}",
        domain="cabinet-ssp-demo.fr",
        tier=tier,
        siret_limit=siret_limit,
        member_limit=member_limit,
        status=status,
        digest_enabled=True,
        digest_freq=digest_freq,
        created_at=BASE_NOW,
        updated_at=BASE_NOW,
    )


def _make_user(user_id: str, email: str) -> User:
    local, _, domain = email.partition("@")
    return User(
        user_id=user_id,
        email_canonical=email,
        email_masked=f"{local[0]}***@{domain}",
        domain=domain,
        created_at=BASE_NOW,
        last_login_at=BASE_NOW,
    )


@pytest.fixture
def sample_catalog() -> FakeCatalogRepository:
    dossiers = [
        _make_dossier(
            "0003800001",
            siret="11111111100011",
            name="Alpha Chimie",
            dept="59",
            status_code="OVERDUE",
            status_label="Échéance dépassée",
            deadline_date=date(2026, 12, 1),
            act_date=date(2026, 6, 1),
            suspension_risk=True,
            primary_category="WATER_RETENTION",
        ),
        _make_dossier(
            "0003800002",
            siret="22222222200022",
            name="Beta Logistique",
            dept="69",
            status_code="OPEN",
            status_label="En cours",
            deadline_date=date(2027, 1, 10),
            act_date=date(2026, 11, 20),
            suspension_risk=False,
            primary_category="FIRE_SAFETY",
        ),
        _make_dossier(
            "0003800003",
            siret="33333333300033",
            name="Gamma Metal",
            dept="59",
            status_code="LIFTED",
            status_label="Levée publiée",
            deadline_date=None,
            act_date=date(2026, 12, 15),
            suspension_risk=False,
            primary_category="AIR_EMISSIONS",
        ),
        _make_dossier(
            "0003800004",
            siret="44444444400044",
            name="Delta Entrepot",
            dept="13",
            status_code="NONE",
            status_label="Aucune APMD active",
            deadline_date=None,
            act_date=None,
            suspension_risk=False,
            primary_category="",
        ),
        _make_dossier(
            "0003800005",
            siret="55555555500055",
            name="Epsilon Plast",
            dept="69",
            status_code="OPEN",
            status_label="En cours",
            deadline_date=date(2027, 3, 15),
            act_date=date(2026, 10, 1),
            suspension_risk=False,
            primary_category="WASTE_STORAGE",
        ),
        _make_dossier(
            "0003800006",
            siret="66666666600066",
            name="Zeta Usine",
            dept="76",
            status_code="SANCTIONED",
            status_label="Sanction L.171-8 II",
            deadline_date=date(2026, 12, 20),
            act_date=date(2026, 12, 18),
            suspension_risk=True,
            primary_category="SEVESO_CONTROLS",
        ),
        _make_dossier(
            "0003800007",
            siret="77777777700077",
            name="=CMD|' /C calc'!A0",
            dept="38",
            city="+Grenoble",
            status_code="OPEN",
            status_label="-En cours",
            deadline_date=date(2027, 1, 5),
            suspension_risk=True,
            primary_category="@SUM(1+1)",
        ),
    ]
    deadlines = [
        DeadlineEntry(
            site_id="0003800001",
            siret="11111111100011",
            site_name="Alpha Chimie",
            city="Lille",
            dept="59",
            status_code="OVERDUE",
            status_label="Échéance dépassée",
            act_date=date(2026, 6, 1),
            deadline_date=date(2026, 12, 1),
            days_remaining=-22,
            is_overdue=True,
            suspension_risk=True,
            primary_category="WATER_RETENTION",
            summary="Rétention eaux extinction",
            referenced_article="Art. L.171-8",
            pdf_url=f"{PDF_BASE}/doc-1",
            source_pdf_page=2,
        ),
        DeadlineEntry(
            site_id="0003800002",
            siret="22222222200022",
            site_name="Beta Logistique",
            city="Lyon",
            dept="69",
            status_code="OPEN",
            status_label="En cours",
            act_date=date(2026, 11, 20),
            deadline_date=date(2027, 1, 10),
            days_remaining=18,
            is_overdue=False,
            suspension_risk=False,
            primary_category="FIRE_SAFETY",
            summary="Sprinklage cellule B",
            referenced_article="Art. 4",
            pdf_url=f"{PDF_BASE}/doc-2",
            source_pdf_page=3,
        ),
        DeadlineEntry(
            site_id="0003800005",
            siret="55555555500055",
            site_name="Epsilon Plast",
            city="Lyon",
            dept="69",
            status_code="OPEN",
            status_label="En cours",
            act_date=date(2026, 10, 1),
            deadline_date=date(2027, 3, 15),
            days_remaining=82,
            is_overdue=False,
            suspension_risk=False,
            primary_category="WASTE_STORAGE",
            summary="Stockage déchets",
            referenced_article="Art. 7",
            pdf_url=f"{PDF_BASE}/doc-5",
            source_pdf_page=1,
        ),
        DeadlineEntry(
            site_id="0003800007",
            siret="77777777700077",
            site_name="=CMD|' /C calc'!A0",
            city="+Grenoble",
            dept="38",
            status_code="OPEN",
            status_label="-En cours",
            act_date=date(2026, 11, 1),
            deadline_date=date(2027, 1, 5),
            days_remaining=13,
            is_overdue=False,
            suspension_risk=True,
            primary_category="@SUM(1+1)",
            summary='\t=HYPERLINK("http://evil.test","click")',
            referenced_article="\r-Art. 1",
            pdf_url=f"{PDF_BASE}/doc-7",
            source_pdf_page=1,
        ),
    ]
    return FakeCatalogRepository(dossiers=dossiers, deadlines=deadlines)


class TestQuotasAndSwaps:
    """Verify 5-SIRET Free cap, QUOTA_80PCT Canary signal, and 2-swaps/30d + 2-min typo grace."""

    def test_free_5_siret_cap_and_idempotent_quota_80pct_signal(
        self, sample_catalog: FakeCatalogRepository
    ) -> None:
        """Adding 5 sites succeeds, 6th raises QuotaExceededError, 4/5 emits QUOTA_80PCT once."""
        tenant = FakeTenantRepository()
        ctx = tenant.seed_workspace(
            _make_workspace("ws-free", tier="free", siret_limit=5),
            _make_user("usr-1", "alice@cabinet-ssp-demo.fr"),
        )
        svc = PortfolioService(tenant, sample_catalog)

        for idx, site_id in enumerate(
            ["0003800001", "0003800002", "0003800003", "0003800004", "0003800005"], start=1
        ):
            entry, count = svc.add_site(ctx, site_id, now=BASE_NOW + timedelta(minutes=idx))
            assert entry.site_id == site_id
            assert count == idx
            if idx < 4:
                assert tenant.list_canary_requests(event_type="QUOTA_80PCT") == []
            else:
                signals = tenant.list_canary_requests(event_type="QUOTA_80PCT")
                assert len(signals) == 1
                assert signals[0].workspace_id == "ws-free"
                assert "11111111100011" not in signals[0].payload_summary

        with pytest.raises(QuotaExceededError) as exc_info:
            svc.add_site(ctx, "0003800006", now=BASE_NOW + timedelta(minutes=10))
        assert exc_info.value.limit == 5

        with pytest.raises(NotFoundError):
            svc.add_site(ctx, "9999999999", now=BASE_NOW + timedelta(minutes=11))

    def test_add_sites_batch_atomic_dedup_quota_and_80pct_signal(
        self, sample_catalog: FakeCatalogRepository
    ) -> None:
        """Batch modal add deduplicates, enforces quota atomically, and fires QUOTA_80PCT once."""
        tenant = FakeTenantRepository()
        ctx = tenant.seed_workspace(
            _make_workspace("ws-free-batch", tier="free", siret_limit=5),
            _make_user("usr-b", "batch@cabinet-ssp-demo.fr"),
        )
        svc = PortfolioService(tenant, sample_catalog)

        # Duplicate ID in payload is deduplicated; reaching 4/5 fires QUOTA_80PCT once.
        added, total = svc.add_sites_batch(
            ctx,
            ["0003800001", "0003800002", "0003800002", "0003800003", "0003800004"],
            now=BASE_NOW,
        )
        assert [entry.site_id for entry in added] == [
            "0003800001",
            "0003800002",
            "0003800003",
            "0003800004",
        ]
        assert total == 4
        signals = tenant.list_canary_requests(event_type="QUOTA_80PCT")
        assert len(signals) == 1
        assert signals[0].workspace_id == "ws-free-batch"
        assert "11111111100011" not in signals[0].payload_summary

        # Batch exceeding remaining quota (2 new vs 1 slot) fails atomically with 0 writes.
        with pytest.raises(QuotaExceededError) as exc_info:
            svc.add_sites_batch(
                ctx,
                ["0003800005", "0003800006"],
                now=BASE_NOW + timedelta(minutes=1),
            )
        assert exc_info.value.limit == 5
        assert tenant.count_watchlist("ws-free-batch") == 4

        # Batch mixing an already-watched site + 1 new site succeeds without duplicating signal.
        added_next, total_next = svc.add_sites_batch(
            ctx,
            ["0003800001", "0003800005"],
            now=BASE_NOW + timedelta(minutes=2),
        )
        assert [entry.site_id for entry in added_next] == ["0003800005"]
        assert total_next == 5
        assert len(tenant.list_canary_requests(event_type="QUOTA_80PCT")) == 1

        # Validation & catalog checks.
        with pytest.raises(ValidationError):
            svc.add_sites_batch(ctx, [], now=BASE_NOW)
        with pytest.raises(ValidationError):
            svc.add_sites_batch(ctx, ["bad/id"], now=BASE_NOW)
        with pytest.raises(ValidationError):
            svc.add_sites_batch(ctx, [f"000380{i:04d}" for i in range(51)], now=BASE_NOW)
        with pytest.raises(NotFoundError):
            svc.add_sites_batch(ctx, ["9999999999"], now=BASE_NOW)

        # Suspended workspace rejected before touching catalog or tenant store.
        susp_ctx = tenant.seed_workspace(
            _make_workspace("ws-susp-batch", status="suspended"),
            _make_user("usr-sb", "susp-batch@cabinet-ssp-demo.fr"),
        )
        with pytest.raises(WorkspaceSuspendedError):
            svc.add_sites_batch(susp_ctx, ["0003800001"], now=BASE_NOW)

    def test_two_swaps_per_30d_and_two_minute_typo_grace(
        self, sample_catalog: FakeCatalogRepository
    ) -> None:
        """Typo grace <= 120s (1/30d) spares swap count; 3rd real swap within 30d fails."""
        tenant = FakeTenantRepository()
        ctx = tenant.seed_workspace(
            _make_workspace("ws-free", tier="free", siret_limit=5),
            _make_user("usr-1", "alice@cabinet-ssp-demo.fr"),
        )
        svc = PortfolioService(tenant, sample_catalog)

        svc.add_site(ctx, "0003800001", now=BASE_NOW)
        svc.add_site(ctx, "0003800002", now=BASE_NOW)
        svc.add_site(ctx, "0003800003", now=BASE_NOW)
        svc.add_site(ctx, "0003800004", now=BASE_NOW)

        # Within 120s -> dossier reports eligible_for_typo_grace=True
        _, is_watched, eligible = svc.get_site_dossier(
            ctx, "0003800001", now=BASE_NOW + timedelta(seconds=90)
        )
        assert is_watched is True
        assert eligible is True

        # Removal #1 at +90s -> consumes typo grace, swaps_used stays 0
        ev_grace = svc.remove_site(ctx, "0003800001", now=BASE_NOW + timedelta(seconds=90))
        assert ev_grace.is_typo_grace is True

        # Typo grace is now exhausted for the 30-day window
        _, _, eligible_after = svc.get_site_dossier(
            ctx, "0003800002", now=BASE_NOW + timedelta(seconds=100)
        )
        assert eligible_after is False

        # Removal #2 at +100s -> grace already used, counts as swap #1
        ev_swap1 = svc.remove_site(ctx, "0003800002", now=BASE_NOW + timedelta(seconds=100))
        assert ev_swap1.is_typo_grace is False

        # Removal #3 at +5min -> counts as swap #2 (cap reached)
        ev_swap2 = svc.remove_site(ctx, "0003800003", now=BASE_NOW + timedelta(minutes=5))
        assert ev_swap2.is_typo_grace is False

        view = svc.get_portfolio_view(ctx, now=BASE_NOW + timedelta(minutes=6))
        assert view.swap_status.swaps_used_30d == 2
        assert view.swap_status.swap_limit_30d == 2
        assert view.swap_status.typo_grace_available is False

        # Removal #4 within 30d -> blocked by SwapCapExceededError
        with pytest.raises(SwapCapExceededError) as exc_info:
            svc.remove_site(ctx, "0003800004", now=BASE_NOW + timedelta(days=10))
        assert exc_info.value.limit == 2

        # After 30 days roll over, removal succeeds again
        ev_after_window = svc.remove_site(ctx, "0003800004", now=BASE_NOW + timedelta(days=31))
        assert ev_after_window.is_typo_grace is False

    def test_enterprise_tier_has_unlimited_swaps(
        self, sample_catalog: FakeCatalogRepository
    ) -> None:
        """Enterprise tier imposes no 30-day swap cap."""
        tenant = FakeTenantRepository()
        ctx = tenant.seed_workspace(
            _make_workspace("ws-ent", tier="enterprise", siret_limit=500, member_limit=15),
            _make_user("usr-e", "ops@enterprise-demo.fr"),
        )
        svc = PortfolioService(tenant, sample_catalog)

        for sid in ("0003800001", "0003800002", "0003800003", "0003800004"):
            svc.add_site(ctx, sid, now=BASE_NOW)
        for idx, sid in enumerate(("0003800001", "0003800002", "0003800003", "0003800004"), 1):
            svc.remove_site(ctx, sid, now=BASE_NOW + timedelta(minutes=10 + idx))

        view = svc.get_portfolio_view(ctx, now=BASE_NOW + timedelta(hours=1))
        assert view.swap_status.swap_limit_30d is None
        assert view.swap_status.swaps_remaining_30d is None


class TestPortfolioViewsExportsAndRgpd:
    """Verify KPIs, filtering, sorting, HQ search, CSV formula safety, Canary & RGPD."""

    def test_portfolio_kpis_filtering_sorting_pagination_and_tenant_isolation(
        self, sample_catalog: FakeCatalogRepository
    ) -> None:
        """Portfolio view computes exact KPIs, sorts cleanly, and isolates workspaces."""
        tenant = FakeTenantRepository()
        ctx_a = tenant.seed_workspace(
            _make_workspace("ws-a", tier="portfolio", siret_limit=100, member_limit=5),
            _make_user("usr-a", "alice@alpha-demo.fr"),
        )
        ctx_b = tenant.seed_workspace(
            _make_workspace("ws-b", tier="free", siret_limit=5, member_limit=1),
            _make_user("usr-b", "bob@beta-demo.fr"),
        )
        svc = PortfolioService(tenant, sample_catalog)

        for sid in (
            "0003800001",
            "0003800002",
            "0003800003",
            "0003800004",
            "0003800005",
            "0003800006",
        ):
            svc.add_site(ctx_a, sid, now=BASE_NOW)
        svc.add_site(ctx_b, "0003800004", now=BASE_NOW)

        view_a = svc.get_portfolio_view(
            ctx_a, sort_by="URGENCY", page=1, page_size=2, reference_date=REF_DATE, now=BASE_NOW
        )
        assert view_a.kpis.total_watched == 6
        assert view_a.kpis.overdue == 1
        assert view_a.kpis.open == 2
        assert view_a.kpis.sanctioned == 1
        assert view_a.kpis.active_apmd == 4
        assert view_a.kpis.critical_30d == 3  # 0001 (-22d), 0006 (-3d), 0002 (+18d)
        assert view_a.kpis.suspension_risk == 2
        assert view_a.kpis.lifted == 1
        assert view_a.kpis.clear == 1
        assert view_a.dept_counts == {"13": 1, "59": 2, "69": 2, "76": 1}
        assert view_a.total_pages == 3
        assert len(view_a.items) == 2
        # Urgency places SANCTIONED & OVERDUE first
        assert [s.site_id for s in view_a.items] == ["0003800006", "0003800001"]

        # Workspace B sees only its single site (zero bleed from A)
        view_b = svc.get_portfolio_view(ctx_b, reference_date=REF_DATE, now=BASE_NOW)
        assert view_b.kpis.total_watched == 1
        assert [s.site_id for s in view_b.items] == ["0003800004"]

        # Dossier watch status is isolated per workspace
        _, watched_a, _ = svc.get_site_dossier(ctx_a, "0003800001", now=BASE_NOW)
        _, watched_b, _ = svc.get_site_dossier(ctx_b, "0003800001", now=BASE_NOW)
        assert watched_a is True
        assert watched_b is False

        # Sorting & filtering options
        by_name = svc.get_portfolio_view(ctx_a, sort_by="NAME_ASC", reference_date=REF_DATE)
        assert [s.name for s in by_name.items] == sorted(s.name for s in by_name.items)

        by_deadline = svc.get_portfolio_view(ctx_a, sort_by="DEADLINE", reference_date=REF_DATE)
        assert by_deadline.items[0].site_id == "0003800001"
        assert by_deadline.items[-1].deadline_date is None

        dept_59 = svc.get_portfolio_view(ctx_a, dept_filter="59", reference_date=REF_DATE)
        assert {s.site_id for s in dept_59.items} == {"0003800001", "0003800003"}

        clear_only = svc.get_portfolio_view(ctx_a, status_filter="CLEAR", reference_date=REF_DATE)
        assert [s.site_id for s in clear_only.items] == ["0003800004"]

        with pytest.raises(ValidationError):
            svc.get_portfolio_view(ctx_a, status_filter="INVALID_FILTER")
        with pytest.raises(ValidationError):
            svc.get_portfolio_view(ctx_a, sort_by="DROP_TABLE")
        with pytest.raises(ValidationError):
            svc.get_site_dossier(ctx_a, "../etc/passwd")

    def test_search_catalog_hq_siren_fallback_and_watched_annotation(
        self, sample_catalog: FakeCatalogRepository
    ) -> None:
        """14-digit HQ SIRET with no direct hit falls back to same-SIREN establishments."""
        tenant = FakeTenantRepository()
        ctx = tenant.seed_workspace(
            _make_workspace("ws-1"),
            _make_user("usr-1", "alice@cabinet-ssp-demo.fr"),
        )
        svc = PortfolioService(tenant, sample_catalog)
        svc.add_site(ctx, "0003800001", now=BASE_NOW)

        # Direct query annotates watched flag and keeps enforcement details unmasked.
        direct = svc.search_catalog_for_workspace(ctx, "Alpha")
        assert len(direct.results) == 1
        assert direct.results[0].site.site_id == "0003800001"
        assert direct.results[0].is_watched is True
        assert direct.results[0].status_masked is False
        assert direct.results[0].site.status_code == "OVERDUE"
        assert direct.hq_suggestions == ()

        # Unindexed HQ SIRET sharing SIREN 222222222 triggers smart HQ fallback with masking.
        hq = svc.search_catalog_for_workspace(ctx, "222 222 222 00099")
        assert hq.results == ()
        assert hq.hq_siren == "222222222"
        assert len(hq.hq_suggestions) == 1
        assert hq.hq_suggestions[0].site.site_id == "0003800002"
        assert hq.hq_suggestions[0].is_watched is False
        assert hq.hq_suggestions[0].status_masked is True
        assert hq.hq_suggestions[0].site.status_code == "NONE"
        assert hq.hq_suggestions[0].site.pdf_url is None

    def test_csv_formula_injection_neutralization_in_exports(
        self, sample_catalog: FakeCatalogRepository
    ) -> None:
        """Portfolio and deadline CSV exports emit UTF-8 BOM, ; separator, and safe cells."""
        assert sanitize_csv_cell("=CMD()") == '"\'=CMD()"'
        assert sanitize_csv_cell("+1+1") == '"\'+1+1"'
        assert sanitize_csv_cell("-2+3") == '"\'-2+3"'
        assert sanitize_csv_cell("@SUM(A1)") == '"\'@SUM(A1)"'
        assert sanitize_csv_cell("\t=1+1") == '"\'\t=1+1"'
        assert sanitize_csv_cell("\r=1+1") == '"\' =1+1"'
        assert sanitize_csv_cell("\n=1+1") == '"\' =1+1"'
        assert sanitize_csv_cell("  =CMD()") == '"\'  =CMD()"'
        assert sanitize_csv_cell("Normal - text") == '"Normal - text"'
        assert sanitize_csv_cell('Acme "Pro" SAS') == '"Acme ""Pro"" SAS"'

        tenant = FakeTenantRepository()
        ctx = tenant.seed_workspace(
            _make_workspace("ws-csv", tier="free", siret_limit=5),
            _make_user("usr-c", "alice@cabinet-ssp-demo.fr"),
        )
        svc = PortfolioService(tenant, sample_catalog)
        svc.add_site(ctx, "0003800007", now=BASE_NOW)

        portfolio_csv = svc.export_portfolio_csv(ctx, reference_date=REF_DATE)
        assert portfolio_csv.startswith("\ufeff")
        p_lines = portfolio_csv.lstrip("\ufeff").splitlines()
        assert len(p_lines) == 2
        assert ";" in p_lines[0]
        assert "\"'=CMD|' /C calc'!A0\"" in p_lines[1]
        assert '"\'+Grenoble"' in p_lines[1]
        assert '"\'-En cours"' in p_lines[1]
        assert '"\'@SUM(1+1)"' in p_lines[1]

        deadlines_csv = svc.export_deadlines_csv(ctx, reference_date=REF_DATE)
        assert deadlines_csv.startswith("\ufeff")
        d_lines = deadlines_csv.lstrip("\ufeff").splitlines()
        assert len(d_lines) == 2
        assert "\"'=CMD|' /C calc'!A0\"" in d_lines[1]
        assert '"\'\t=HYPERLINK(""http://evil.test"",""click"")"' in d_lines[1]
        assert '"\' -Art. 1"' in d_lines[1]

    def test_list_deadlines_scoping_and_horizon_filters(
        self, sample_catalog: FakeCatalogRepository
    ) -> None:
        """Deadlines include only workspace watched sites and respect horizon/dept filters."""
        tenant = FakeTenantRepository()
        ctx = tenant.seed_workspace(
            _make_workspace("ws-dl"),
            _make_user("usr-dl", "alice@cabinet-ssp-demo.fr"),
        )
        svc = PortfolioService(tenant, sample_catalog)
        svc.add_site(ctx, "0003800001", now=BASE_NOW)
        svc.add_site(ctx, "0003800002", now=BASE_NOW)
        svc.add_site(ctx, "0003800005", now=BASE_NOW)

        assert len(svc.list_deadlines(ctx, horizon="ALL", reference_date=REF_DATE)) == 3
        overdue = svc.list_deadlines(ctx, horizon="OVERDUE", reference_date=REF_DATE)
        assert [d.site_id for d in overdue] == ["0003800001"]
        soon_30 = svc.list_deadlines(ctx, horizon="SOON_30", reference_date=REF_DATE)
        assert [d.site_id for d in soon_30] == ["0003800001", "0003800002"]
        dept_69 = svc.list_deadlines(ctx, dept="69", reference_date=REF_DATE)
        assert [d.site_id for d in dept_69] == ["0003800002", "0003800005"]

        with pytest.raises(ValidationError):
            svc.list_deadlines(ctx, horizon="NEXT_YEAR")

    def test_canary_request_rejects_siret_lists(
        self, sample_catalog: FakeCatalogRepository
    ) -> None:
        """Canary commercial requests forbid 14-digit SIRET identifiers in payload."""
        tenant = FakeTenantRepository()
        ctx = tenant.seed_workspace(
            _make_workspace("ws-canary"),
            _make_user("usr-1", "alice@cabinet-ssp-demo.fr"),
        )
        svc = PortfolioService(tenant, sample_catalog)

        req = svc.submit_canary_request(
            ctx,
            event_type="UPGRADE_REQUEST",
            payload_summary="Need Portfolio tier for ~45 sites and 3 analysts.",
            suggested_tier="portfolio",
            now=BASE_NOW,
        )
        assert req.workspace_id == "ws-canary"
        assert req.user_masked_email == "a***@cabinet-ssp-demo.fr"
        assert req.suggested_tier == "portfolio"

        for forbidden_payload in (
            "Please monitor 89058387500020 urgently",
            "List: 890 583 875 00020, 111 222 333 00044",
            "SIRET 890-583-875-00020",
            "",
        ):
            with pytest.raises(ValidationError):
                svc.submit_canary_request(
                    ctx,
                    event_type="API_ACCESS_REQUEST",
                    payload_summary=forbidden_payload,
                    now=BASE_NOW,
                )

    def test_rgpd_delete_restricted_to_free_tier_and_exact_supprimer(
        self, sample_catalog: FakeCatalogRepository
    ) -> None:
        """Self-serve RGPD delete requires free tier + exact 'SUPPRIMER', logs audit, revokes."""
        tenant = FakeTenantRepository()
        ctx_free = tenant.seed_workspace(
            _make_workspace("ws-free", tier="free", siret_limit=5),
            _make_user("usr-f", "free@cabinet-ssp-demo.fr"),
        )
        ctx_paid = tenant.seed_workspace(
            _make_workspace("ws-paid", tier="essentiel", siret_limit=25, member_limit=3),
            _make_user("usr-p", "paid@cabinet-ssp-demo.fr"),
        )
        svc = PortfolioService(tenant, sample_catalog)

        # Paid workspace cannot self-delete
        with pytest.raises(ForbiddenError):
            svc.delete_own_free_workspace(ctx_paid, confirm_text="SUPPRIMER", now=BASE_NOW)

        # Wrong confirmation strings rejected
        for bad_text in ("", "supprimer", "DELETE", "SUPPRIMER!"):
            with pytest.raises(ValidationError):
                svc.delete_own_free_workspace(ctx_free, confirm_text=bad_text, now=BASE_NOW)

        assert tenant.get_workspace("ws-free") is not None

        # Exact SUPPRIMER deletes only ctx_free, revokes sessions, writes audit log
        revoked = svc.delete_own_free_workspace(
            ctx_free, confirm_text="  SUPPRIMER  ", now=BASE_NOW
        )
        assert revoked == 1
        assert tenant.get_workspace("ws-free") is None
        assert tenant.get_workspace("ws-paid") is not None
        assert len(tenant.audit_logs) == 1
        assert tenant.audit_logs[0].action == "SELF_SERVE_DELETE_FREE_WORKSPACE"
        assert tenant.audit_logs[0].workspace_id == "ws-free"

    def test_suspended_workspace_is_blocked_at_service_layer(
        self, sample_catalog: FakeCatalogRepository
    ) -> None:
        """Suspended workspaces cannot read portfolio or add sites."""
        tenant = FakeTenantRepository()
        ctx = tenant.seed_workspace(
            _make_workspace("ws-susp", status="suspended"),
            _make_user("usr-s", "susp@cabinet-ssp-demo.fr"),
        )
        svc = PortfolioService(tenant, sample_catalog)

        with pytest.raises(WorkspaceSuspendedError):
            svc.get_portfolio_view(ctx)
        with pytest.raises(WorkspaceSuspendedError):
            svc.add_site(ctx, "0003800001")


class TestDigestService:
    """Verify digest preference gating, masked member lists, and workspace isolation."""

    def test_digest_preferences_and_tenant_scoped_preview(
        self, sample_catalog: FakeCatalogRepository
    ) -> None:
        """Free tier blocks daily digest; preview exposes only masked emails and own sites."""
        tenant = FakeTenantRepository()
        extra_member = WorkspaceMember(
            workspace_id="ws-paid",
            user_id="usr-colleague",
            email_canonical="colleague@cabinet-ssp-demo.fr",
            email_masked="c***@cabinet-ssp-demo.fr",
            added_at=BASE_NOW,
        )
        ctx_free = tenant.seed_workspace(
            _make_workspace("ws-free", tier="free", siret_limit=5),
            _make_user("usr-f", "solo@cabinet-ssp-demo.fr"),
        )
        ctx_paid = tenant.seed_workspace(
            _make_workspace("ws-paid", tier="portfolio", siret_limit=100, member_limit=5),
            _make_user("usr-p", "lead@cabinet-ssp-demo.fr"),
            extra_members=(extra_member,),
        )
        portfolio_svc = PortfolioService(tenant, sample_catalog)
        digest_svc = DigestService(tenant, sample_catalog)

        portfolio_svc.add_site(ctx_free, "0003800001", now=BASE_NOW)
        portfolio_svc.add_site(ctx_paid, "0003800002", now=BASE_NOW)

        # Free workspace cannot switch to daily digest
        with pytest.raises(ForbiddenError):
            digest_svc.update_digest_preferences(
                ctx_free, digest_enabled=True, digest_freq="daily", now=BASE_NOW
            )

        # Free workspace can pause weekly digest
        paused = digest_svc.update_digest_preferences(
            ctx_free, digest_enabled=False, digest_freq="weekly", now=BASE_NOW
        )
        assert paused.digest_enabled is False
        assert paused.digest_freq == "weekly"

        # Paid workspace can enable daily digest
        daily_ws = digest_svc.update_digest_preferences(
            ctx_paid, digest_enabled=True, digest_freq="daily", now=BASE_NOW
        )
        assert daily_ws.digest_enabled is True
        assert daily_ws.digest_freq == "daily"

        settings_paid = digest_svc.get_digest_settings(ctx_paid, reference_date=REF_DATE)
        assert settings_paid.digest_enabled is True
        assert settings_paid.digest_freq == "daily"
        assert settings_paid.daily_allowed is True
        assert settings_paid.recipient_masked_emails == (
            "l***@cabinet-ssp-demo.fr",
            "c***@cabinet-ssp-demo.fr",
        )
        # Never leaks raw canonical emails or ws-free's site
        assert "lead@cabinet-ssp-demo.fr" not in str(settings_paid.model_dump())
        assert "colleague@cabinet-ssp-demo.fr" not in str(settings_paid.model_dump())
        assert [s.site_id for s in settings_paid.preview.highlighted_sites] == ["0003800002"]
