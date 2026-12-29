"""Contract parity tests for MemoryOutboundRepository and FirestoreOutboundRepository.

Verifies identical behavior across both persistence implementations using a
strict fake Firestore client that exercises real ``@firestore.transactional``,
enforces reads-before-writes, validates Firestore wire encoding via
``google.cloud.firestore_v1._helpers.encode_value``, and rejects path-traversal
document identifiers.
"""

from __future__ import annotations

import copy
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, date, datetime, timedelta
from typing import Any

import pytest
from google.cloud.firestore_v1 import _helpers as firestore_helpers
from pydantic import ValidationError as PydanticValidationError

from vigilsite.exceptions import ValidationError, VigilSiteError
from vigilsite.outbound.models import (
    AccountArchetype,
    AccountStatus,
    LeadStatus,
    OutboundAccount,
    OutboundAngle,
    OutboundDraftBundle,
    OutboundLead,
    OutboundSignal,
    compute_lead_id,
)
from vigilsite.repositories.outbound_repo import (
    COL_OUTBOUND_ACCOUNTS,
    COL_OUTBOUND_DINUM_CACHE,
    COL_OUTBOUND_LEADS,
    COL_OUTBOUND_STATE,
    DOC_WEEKLY_CURSOR,
    FirestoreOutboundRepository,
    MemoryOutboundRepository,
    OutboundRepository,
)

# ---------------------------------------------------------------------------
# Strict Fake Firestore Client (Real @firestore.transactional + Wire Encoding)
# ---------------------------------------------------------------------------


def _assert_firestore_encodable(data: dict[str, Any]) -> None:
    """Verify every value in ``data`` is accepted by real Firestore wire encoding."""
    firestore_helpers.encode_dict(data)


class _FakeDocumentSnapshot:
    """In-memory stand-in for google.cloud.firestore.DocumentSnapshot."""

    def __init__(
        self,
        reference: _FakeDocumentReference,
        data: dict[str, Any] | None,
    ) -> None:
        self.reference = reference
        self.id = reference.id
        self._data = copy.deepcopy(data) if data is not None else None

    @property
    def exists(self) -> bool:
        return self._data is not None

    def to_dict(self) -> dict[str, Any] | None:
        return copy.deepcopy(self._data) if self._data is not None else None


class _FakeDocumentReference:
    """In-memory stand-in for google.cloud.firestore.DocumentReference."""

    def __init__(self, client: _FakeFirestoreClient, collection_name: str, doc_id: str) -> None:
        if "/" in doc_id:
            raise ValueError(f"Firestore document ID must not contain slashes: {doc_id!r}")
        self._client = client
        self.collection_name = collection_name
        self.id = doc_id

    @property
    def path(self) -> str:
        return f"{self.collection_name}/{self.id}"

    def get(self, transaction: _FakeTransaction | None = None) -> _FakeDocumentSnapshot:
        if transaction is not None:
            transaction._assert_read_allowed()
            data = transaction._snapshot_data(self.collection_name, self.id)
        else:
            data = self._client._collections.get(self.collection_name, {}).get(self.id)
        return _FakeDocumentSnapshot(self, data)

    def set(self, data: dict[str, Any]) -> None:
        _assert_firestore_encodable(data)
        self._client._collections.setdefault(self.collection_name, {})[self.id] = copy.deepcopy(
            data
        )

    def update(self, fields: dict[str, Any]) -> None:
        _assert_firestore_encodable(fields)
        col = self._client._collections.setdefault(self.collection_name, {})
        if self.id not in col:
            raise KeyError(f"Document {self.path} does not exist")
        col[self.id].update(copy.deepcopy(fields))

    def delete(self) -> None:
        self._client._collections.get(self.collection_name, {}).pop(self.id, None)


class _FakeQuery:
    """In-memory stand-in for Firestore CollectionReference / Query."""

    def __init__(
        self,
        client: _FakeFirestoreClient,
        collection_name: str,
        filters: tuple[tuple[str, str, Any], ...] = (),
        limit_value: int | None = None,
    ) -> None:
        self._client = client
        self._collection_name = collection_name
        self._filters = filters
        self._limit = limit_value

    def document(self, doc_id: str) -> _FakeDocumentReference:
        return _FakeDocumentReference(self._client, self._collection_name, doc_id)

    def where(
        self,
        field_path: str | None = None,
        op_string: str | None = None,
        value: Any = None,
        *,
        filter: Any = None,
    ) -> _FakeQuery:
        if filter is not None:
            f_path = filter.field_path
            f_op = filter.op_string
            f_val = filter.value
        else:
            assert field_path is not None and op_string is not None
            f_path, f_op, f_val = field_path, op_string, value
        return _FakeQuery(
            self._client,
            self._collection_name,
            (*self._filters, (f_path, f_op, f_val)),
            self._limit,
        )

    def limit(self, count: int) -> _FakeQuery:
        return _FakeQuery(self._client, self._collection_name, self._filters, count)

    def _matches(self, data: dict[str, Any]) -> bool:
        for field_path, op_string, expected in self._filters:
            actual = data.get(field_path)
            if op_string == "==":
                if actual != expected:
                    return False
            elif op_string == "in":
                if actual not in expected:
                    return False
            elif op_string == ">=":
                if actual is None or actual < expected:
                    return False
            elif op_string == "<=":
                if actual is None or actual > expected:
                    return False
            else:
                raise NotImplementedError(f"Unsupported filter operator: {op_string}")
        return True

    def stream(
        self,
        transaction: _FakeTransaction | None = None,
    ) -> list[_FakeDocumentSnapshot]:
        if transaction is not None:
            transaction._assert_read_allowed()
            source = transaction._snapshot_collection(self._collection_name)
        else:
            source = self._client._collections.get(self._collection_name, {})
        results: list[_FakeDocumentSnapshot] = []
        for doc_id, data in sorted(source.items()):
            if self._matches(data):
                ref = _FakeDocumentReference(self._client, self._collection_name, doc_id)
                results.append(_FakeDocumentSnapshot(ref, data))
                if self._limit is not None and len(results) >= self._limit:
                    break
        return results


class _FakeTransaction:
    """In-memory transaction honoring Firestore's real @_Transactional protocol."""

    def __init__(self, client: _FakeFirestoreClient) -> None:
        self._client = client
        self._id: bytes | None = None
        self._read_only = False
        self._max_attempts = 5
        self._wrote = False
        self._base_snapshot: dict[str, dict[str, dict[str, Any]]] = {}
        self._ops: list[tuple[str, _FakeDocumentReference, dict[str, Any] | None]] = []

    def _clean_up(self) -> None:
        self._id = None
        self._wrote = False
        self._ops.clear()

    def _begin(self, retry_id: bytes | None = None) -> None:
        self._id = retry_id or b"fake-outbound-txn"
        self._wrote = False
        self._ops.clear()
        self._base_snapshot = copy.deepcopy(self._client._collections)

    def _assert_read_allowed(self) -> None:
        if self._wrote:
            raise RuntimeError("Firestore forbids read operations after writes in a transaction.")

    def _snapshot_data(self, collection_name: str, doc_id: str) -> dict[str, Any] | None:
        return self._base_snapshot.get(collection_name, {}).get(doc_id)

    def _snapshot_collection(self, collection_name: str) -> dict[str, dict[str, Any]]:
        return self._base_snapshot.get(collection_name, {})

    def set(self, ref: _FakeDocumentReference, data: dict[str, Any]) -> None:
        _assert_firestore_encodable(data)
        self._wrote = True
        self._ops.append(("set", ref, copy.deepcopy(data)))

    def update(self, ref: _FakeDocumentReference, fields: dict[str, Any]) -> None:
        _assert_firestore_encodable(fields)
        self._wrote = True
        self._ops.append(("update", ref, copy.deepcopy(fields)))

    def delete(self, ref: _FakeDocumentReference) -> None:
        self._wrote = True
        self._ops.append(("delete", ref, None))

    def _commit(self) -> None:
        staged = copy.deepcopy(self._client._collections)
        for kind, ref, payload in self._ops:
            col = staged.setdefault(ref.collection_name, {})
            if kind == "set":
                assert payload is not None
                col[ref.id] = payload
            elif kind == "update":
                assert payload is not None
                if ref.id not in col:
                    raise KeyError(f"Document {ref.path} does not exist")
                col[ref.id].update(payload)
            elif kind == "delete":
                col.pop(ref.id, None)
        self._client._collections = staged
        self._ops.clear()
        self._id = None

    def _rollback(self) -> None:
        self._ops.clear()
        self._id = None


class _FakeFirestoreClient:
    """In-memory Firestore Client supporting transactions, queries, and wire checks."""

    def __init__(self) -> None:
        self._collections: dict[str, dict[str, dict[str, Any]]] = {}

    def collection(self, name: str) -> _FakeQuery:
        return _FakeQuery(self, name)

    def transaction(self) -> _FakeTransaction:
        return _FakeTransaction(self)


# ---------------------------------------------------------------------------
# Factories & Parametrized Fixture
# ---------------------------------------------------------------------------


def _make_lead(
    *,
    site_id: str = "0007201587",
    act_date: date = date(2026, 12, 18),
    lead_id: str | None = None,
    company_domain: str | None = "cartol-industrie.fr",
    angle: OutboundAngle = "ANGLE_A_MULTI_SITE_HQ",
    status: LeadStatus = "NEW",
    score: int = 85,
    created_at: datetime | None = None,
    next_followup_date: date | None = None,
    deadline_date: date | None = date(2027, 3, 10),
    notes: str = "",
) -> OutboundLead:
    ts = created_at or datetime(2026, 12, 29, 8, 0, tzinfo=UTC)
    resolved_id = lead_id if lead_id is not None else compute_lead_id(site_id, act_date)
    signal = OutboundSignal(
        site_id=site_id,
        siret="12345678900014",
        siren="123456789",
        catalog_site_name="CARTOL INDUSTRIE",
        dinum_legal_name="HEULIEZ SAS",
        operator_mismatch=True,
        parent_company_name="HOLDING CARTOL",
        company_size="ETI",
        open_establishments=0,
        company_domain=company_domain,
        municipality="Cerizay",
        department_code="79",
        is_metropolitan=True,
        regime="AUTORISATION",
        is_seveso=False,
        seveso_status="NON_SEVESO",
        is_ied=True,
        priorite_nationale=True,
        rubriques=("2565", "3260"),
        enforcement_kind="APMD",
        act_date=act_date,
        primary_pdf_url=f"https://www.georisques.gouv.fr/doc/{site_id}_{act_date.isoformat()}.pdf",
        extra_act_urls=(f"https://www.georisques.gouv.fr/doc/{site_id}_extra.pdf",),
        primary_category="PFAS_HAZARDOUS_SUBSTANCES",
        deadline_date=deadline_date,
        suspension_risk=True,
        nc_count=7,
        top_nc_summary="Surveillance PFAS et bassin de rétention non conforme.",
        ai_summary="APMD avec 7 non-conformités et échéance mars 2027.",
        be_command_required=True,
        be_command_excerpt="faire realiser un diagnostic par un bureau d'etudes certifie",
        private_named_consultancies=("burgeap",),
        siren_distinct_sites_in_history=3,
        score=score,
        reasons=("MULTI_SITE_SIREN_3PLUS", "IED", "BE_COMMAND_REQUIRED"),
        angle=angle,
    )
    drafts = OutboundDraftBundle(
        email_subject="Suivi ICPE multi-sites",
        email_t1_body="Bonjour, arrêté ICPE publié sur Géorisques en décembre 2026.",
        linkedin_dm_t1="Bonjour, En parallèle de mon poste, veille ICPE Géorisques décembre 2026.",
        followup_r1_body="Je peux vous transmettre le diagnostic CSV gratuit si utile.",
        breakup_body="Je ne vous relance plus, restant disponible si le sujet revient.",
        mailto_url="mailto:?subject=Suivi%20ICPE&body=Bonjour",
        linkedin_search_url="https://www.linkedin.com/search/results/people/?keywords=HSE",
        lint_passed=True,
        lint_errors=(),
    )
    return OutboundLead(
        lead_id=resolved_id,
        period_key="2026-W53",
        signal=signal,
        drafts=drafts,
        mx_gateway="GOOGLE",
        recommended_channel="EMAIL_OR_LINKEDIN",
        status=status,
        created_at=ts,
        updated_at=ts,
        next_followup_date=next_followup_date,
        notes=notes,
    )


def _make_account(
    *,
    account_id: str = "acc_ssp_001",
    company_name: str = "Atelier Sols Industriels",
    domain: str = "atelier-sols.fr",
    archetype: AccountArchetype = "SSP",
    status: AccountStatus = "ACTIVE",
    contact_name: str | None = None,
    contact_email: str | None = None,
    contact_linkedin_url: str | None = None,
    last_contacted_at: datetime | None = None,
    created_at: datetime | None = None,
) -> OutboundAccount:
    ts = created_at or datetime(2026, 12, 20, 9, 0, tzinfo=UTC)
    return OutboundAccount(
        account_id=account_id,
        company_name=company_name,
        domain=domain,
        archetype=archetype,
        target_role="Directeur Technique SSP",
        contact_name=contact_name,
        contact_email=contact_email,
        contact_linkedin_url=contact_linkedin_url,
        mx_gateway="MICROSOFT_365",
        status=status,
        last_contacted_at=last_contacted_at,
        created_at=ts,
    )


@pytest.fixture(params=["memory", "firestore"])
def outbound_repo(request: pytest.FixtureRequest) -> OutboundRepository:
    """Parametrized fixture yielding both Memory and fake-backed Firestore repos."""
    if request.param == "memory":
        return MemoryOutboundRepository()
    return FirestoreOutboundRepository(client=_FakeFirestoreClient())


# ---------------------------------------------------------------------------
# Shared Contract Parity Tests Across Both Implementations
# ---------------------------------------------------------------------------


def test_protocol_conformance(outbound_repo: OutboundRepository) -> None:
    """Both backends satisfy the runtime-checkable OutboundRepository protocol."""
    assert isinstance(outbound_repo, OutboundRepository)


def test_lead_upsert_get_list_and_rgpd_delete(outbound_repo: OutboundRepository) -> None:
    """Leads round-trip frozen fields, filter/sort deterministically, and hard-delete cleanly."""
    t1 = datetime(2026, 12, 28, 8, 0, tzinfo=UTC)
    t2 = datetime(2026, 12, 29, 8, 0, tzinfo=UTC)

    lead_a = _make_lead(
        site_id="0007201587",
        angle="ANGLE_A_MULTI_SITE_HQ",
        status="NEW",
        score=80,
        created_at=t1,
    )
    lead_b = _make_lead(
        site_id="0006114361",
        angle="ANGLE_C_SSP_DEMAND",
        status="NEW",
        score=95,
        created_at=t2,
    )
    lead_c = _make_lead(
        site_id="0005500011",
        angle="ANGLE_C_SSP_DEMAND",
        status="SENT_T1",
        score=70,
        created_at=t2,
    )

    assert outbound_repo.upsert_lead(lead_a) == lead_a
    assert outbound_repo.upsert_lead(lead_b) == lead_b
    assert outbound_repo.upsert_lead(lead_c) == lead_c

    fetched = outbound_repo.get_lead(lead_a.lead_id)
    assert fetched == lead_a
    assert fetched is not None
    assert fetched.signal.deadline_date == date(2027, 3, 10)
    assert fetched.signal.rubriques == ("2565", "3260")
    assert fetched.signal.operator_mismatch is True
    frozen_field = "status"
    with pytest.raises(PydanticValidationError):
        setattr(fetched, frozen_field, "CONVERTED")
    assert outbound_repo.get_lead("missing_lead_01") is None

    # Upsert overwrites existing lead idempotently.
    lead_a_updated = lead_a.model_copy(update={"notes": "Reviewed by founder"})
    outbound_repo.upsert_lead(lead_a_updated)
    reloaded = outbound_repo.get_lead(lead_a.lead_id)
    assert reloaded is not None and reloaded.notes == "Reviewed by founder"

    # Filtering by status, angle, and limit with deterministic newest/highest-score sort.
    all_leads = outbound_repo.list_leads()
    assert [lead.lead_id for lead in all_leads] == [lead_b.lead_id, lead_c.lead_id, lead_a.lead_id]

    ssp_new = outbound_repo.list_leads(status="NEW", angle="ANGLE_C_SSP_DEMAND")
    assert [lead.lead_id for lead in ssp_new] == [lead_b.lead_id]

    limited = outbound_repo.list_leads(limit=2)
    assert len(limited) == 2
    assert outbound_repo.list_leads(limit=0) == []

    # RGPD hard deletion.
    assert outbound_repo.delete_lead(lead_a.lead_id) is True
    assert outbound_repo.get_lead(lead_a.lead_id) is None
    assert outbound_repo.delete_lead(lead_a.lead_id) is False


def test_update_lead_status_and_due_followups(outbound_repo: OutboundRepository) -> None:
    """Status transitions preserve send timestamps, schedule follow-ups, and close on terminal."""
    created_at = datetime(2026, 12, 29, 7, 50, tzinfo=UTC)
    sent_t1_ts = datetime(2026, 12, 29, 9, 0, tzinfo=UTC)
    sent_r1_ts = datetime(2027, 1, 2, 10, 0, tzinfo=UTC)
    replied_ts = datetime(2027, 1, 4, 15, 0, tzinfo=UTC)

    lead_due_early = _make_lead(site_id="0001000001", score=60, created_at=created_at)
    lead_due_same_day_high = _make_lead(site_id="0001000002", score=95, created_at=created_at)
    lead_future = _make_lead(site_id="0001000003", score=99, created_at=created_at)
    lead_new_with_date = _make_lead(
        site_id="0001000004",
        score=99,
        created_at=created_at,
        next_followup_date=date(2027, 1, 1),
    )

    for lead in (lead_due_early, lead_due_same_day_high, lead_future, lead_new_with_date):
        outbound_repo.upsert_lead(lead)

    # Missing lead returns None cleanly.
    assert outbound_repo.update_lead_status("nonexistent_id", "SENT_T1", now=sent_t1_ts) is None

    # NEW -> SENT_T1 sets sent_t1_at, next_followup_date, and notes.
    t1_updated = outbound_repo.update_lead_status(
        lead_due_early.lead_id,
        "SENT_T1",
        now=sent_t1_ts,
        sent_t1_at=sent_t1_ts,
        next_followup_date=date(2027, 1, 1),
        notes="Sent via Google Workspace",
    )
    assert t1_updated is not None
    assert t1_updated.status == "SENT_T1"
    assert t1_updated.sent_t1_at == sent_t1_ts
    assert t1_updated.next_followup_date == date(2027, 1, 1)
    assert t1_updated.notes == "Sent via Google Workspace"

    outbound_repo.update_lead_status(
        lead_due_same_day_high.lead_id,
        "SENT_R1",
        now=sent_r1_ts,
        sent_t1_at=sent_t1_ts,
        sent_r1_at=sent_r1_ts,
        next_followup_date=date(2027, 1, 2),
    )
    outbound_repo.update_lead_status(
        lead_future.lead_id,
        "SENT_T1",
        now=sent_t1_ts,
        sent_t1_at=sent_t1_ts,
        next_followup_date=date(2027, 1, 5),
    )

    # Only SENT_T1 / SENT_R1 with next_followup_date <= as_of_date are returned.
    due = outbound_repo.list_due_followups(date(2027, 1, 2))
    assert [lead.lead_id for lead in due] == [
        lead_due_early.lead_id,
        lead_due_same_day_high.lead_id,
    ]

    # SENT_T1 -> SENT_R1 preserves sent_t1_at and notes when omitted.
    r1_updated = outbound_repo.update_lead_status(
        lead_due_early.lead_id,
        "SENT_R1",
        now=sent_r1_ts,
        sent_r1_at=sent_r1_ts,
        next_followup_date=date(2027, 1, 8),
    )
    assert r1_updated is not None
    assert r1_updated.sent_t1_at == sent_t1_ts
    assert r1_updated.sent_r1_at == sent_r1_ts
    assert r1_updated.notes == "Sent via Google Workspace"
    assert r1_updated.next_followup_date == date(2027, 1, 8)

    # Transition to terminal REPLIED clears next_followup_date even if passed.
    replied = outbound_repo.update_lead_status(
        lead_due_early.lead_id,
        "REPLIED",
        now=replied_ts,
        next_followup_date=date(2027, 1, 20),
    )
    assert replied is not None
    assert replied.status == "REPLIED"
    assert replied.next_followup_date is None
    assert replied.sent_t1_at == sent_t1_ts
    assert replied.sent_r1_at == sent_r1_ts
    assert lead_due_early.lead_id not in {
        lead.lead_id for lead in outbound_repo.list_due_followups(date(2027, 12, 31))
    }

    # Explicit notes="" clears notes, naive datetimes normalize to UTC, and notes > 2000 fail.
    cleared = outbound_repo.update_lead_status(
        lead_due_early.lead_id,
        "REPLIED",
        now=datetime(2027, 1, 5, 9, 30),
        notes="",
    )
    assert cleared is not None
    assert cleared.notes == ""
    assert cleared.updated_at == datetime(2027, 1, 5, 9, 30, tzinfo=UTC)

    with pytest.raises(ValidationError):
        outbound_repo.update_lead_status(
            lead_due_early.lead_id,
            "REPLIED",
            now=replied_ts,
            notes="x" * 2001,
        )


def test_suppress_leads_by_domain(outbound_repo: OutboundRepository) -> None:
    """Domain suppression suppresses only non-terminal matching leads and clears follow-ups."""
    now = datetime(2026, 12, 29, 12, 0, tzinfo=UTC)
    suppress_ts = now + timedelta(hours=2)

    lead_new = _make_lead(
        site_id="0002000001",
        company_domain="acme-industrie.fr",
        status="NEW",
        created_at=now,
    )
    lead_sent = _make_lead(
        site_id="0002000002",
        company_domain="acme-industrie.fr",
        status="SENT_T1",
        next_followup_date=date(2027, 1, 2),
        created_at=now,
    )
    lead_followup_due = _make_lead(
        site_id="0002000007",
        company_domain="acme-industrie.fr",
        status="FOLLOWUP_DUE",
        next_followup_date=date(2027, 1, 2),
        created_at=now,
    )
    lead_sent_r1 = _make_lead(
        site_id="0002000008",
        company_domain="acme-industrie.fr",
        status="SENT_R1",
        next_followup_date=date(2027, 1, 8),
        created_at=now,
    )
    lead_breakup_due = _make_lead(
        site_id="0002000009",
        company_domain="acme-industrie.fr",
        status="BREAKUP_DUE",
        next_followup_date=date(2027, 1, 9),
        created_at=now,
    )
    lead_converted = _make_lead(
        site_id="0002000003",
        company_domain="acme-industrie.fr",
        status="CONVERTED",
        created_at=now,
    )
    lead_replied = _make_lead(
        site_id="0002000004",
        company_domain="acme-industrie.fr",
        status="REPLIED",
        created_at=now,
    )
    lead_dismissed = _make_lead(
        site_id="0002000010",
        company_domain="acme-industrie.fr",
        status="DISMISSED",
        created_at=now,
    )
    lead_other = _make_lead(
        site_id="0002000005",
        company_domain="other-corp.fr",
        status="SENT_T1",
        next_followup_date=date(2027, 1, 2),
        created_at=now,
    )
    lead_no_domain = _make_lead(
        site_id="0002000006",
        company_domain=None,
        status="NEW",
        created_at=now,
    )

    for lead in (
        lead_new,
        lead_sent,
        lead_followup_due,
        lead_sent_r1,
        lead_breakup_due,
        lead_converted,
        lead_replied,
        lead_dismissed,
        lead_other,
        lead_no_domain,
    ):
        outbound_repo.upsert_lead(lead)

    # Empty/whitespace domain is a safe no-op.
    assert outbound_repo.suppress_leads_by_domain("   ", now=suppress_ts) == 0

    # Mixed case + www prefix matches normalized signal.company_domain cleanly.
    suppressed_count = outbound_repo.suppress_leads_by_domain(
        "  WWW.ACME-INDUSTRIE.FR. ",
        now=suppress_ts,
    )
    assert suppressed_count == 5

    # Idempotent on repeated suppression calls.
    assert outbound_repo.suppress_leads_by_domain("acme-industrie.fr", now=suppress_ts) == 0

    for active_lead in (lead_new, lead_sent, lead_followup_due, lead_sent_r1, lead_breakup_due):
        reloaded = outbound_repo.get_lead(active_lead.lead_id)
        assert reloaded is not None
        assert reloaded.status == "SUPPRESSED_SIGNUP"
        assert reloaded.next_followup_date is None
        assert reloaded.updated_at == suppress_ts

    reloaded_converted = outbound_repo.get_lead(lead_converted.lead_id)
    reloaded_replied = outbound_repo.get_lead(lead_replied.lead_id)
    reloaded_dismissed = outbound_repo.get_lead(lead_dismissed.lead_id)
    reloaded_other = outbound_repo.get_lead(lead_other.lead_id)
    reloaded_none = outbound_repo.get_lead(lead_no_domain.lead_id)

    assert reloaded_converted is not None and reloaded_converted.status == "CONVERTED"
    assert reloaded_replied is not None and reloaded_replied.status == "REPLIED"
    assert reloaded_dismissed is not None and reloaded_dismissed.status == "DISMISSED"
    assert reloaded_other is not None and reloaded_other.status == "SENT_T1"
    assert reloaded_none is not None and reloaded_none.status == "NEW"


def test_accounts_rotation_and_contacted_tracking(outbound_repo: OutboundRepository) -> None:
    """Accounts filter by archetype/status and rotate uncontacted-first then oldest-contacted."""
    t0 = datetime(2026, 12, 1, 9, 0, tzinfo=UTC)
    t1 = datetime(2026, 12, 10, 9, 0, tzinfo=UTC)
    t2 = datetime(2026, 12, 20, 9, 0, tzinfo=UTC)

    acc_uncontacted = _make_account(
        account_id="acc_ssp_02",
        domain="sol-b.fr",
        archetype="SSP",
        last_contacted_at=None,
        created_at=t1,
    )
    acc_stale = _make_account(
        account_id="acc_ssp_01",
        domain="sol-a.fr",
        archetype="SSP",
        last_contacted_at=t1,
        created_at=t0,
    )
    acc_paused = _make_account(
        account_id="acc_ssp_03",
        domain="sol-c.fr",
        archetype="SSP",
        status="PAUSED",
        created_at=t0,
    )
    acc_reit = _make_account(
        account_id="acc_reit_01",
        domain="fonciere.fr",
        archetype="REIT_LOGISTICS",
        created_at=t0,
    )

    for acc in (acc_stale, acc_uncontacted, acc_paused, acc_reit):
        outbound_repo.upsert_account(acc)

    active_ssp = outbound_repo.list_accounts(archetype="SSP", status="ACTIVE")
    assert [a.account_id for a in active_ssp] == ["acc_ssp_02", "acc_ssp_01"]

    all_ssp = outbound_repo.list_accounts(archetype="SSP")
    assert {a.account_id for a in all_ssp} == {"acc_ssp_01", "acc_ssp_02", "acc_ssp_03"}
    assert len(outbound_repo.list_accounts()) == 4

    active_all = outbound_repo.list_accounts(status="ACTIVE", limit=2)
    assert len(active_all) == 2
    assert outbound_repo.list_accounts(limit=0) == []

    assert outbound_repo.mark_account_contacted("acc_missing", contacted_at=t2) is None
    contacted = outbound_repo.mark_account_contacted("acc_ssp_02", contacted_at=t2)
    assert contacted is not None and contacted.last_contacted_at == t2

    # After contacting acc_ssp_02 at t2, acc_ssp_01 (contacted earlier at t1) now rotates first.
    rotated_ssp = outbound_repo.list_accounts(archetype="SSP", status="ACTIVE")
    assert [a.account_id for a in rotated_ssp] == ["acc_ssp_01", "acc_ssp_02"]


def test_accounts_contact_fields_round_trip_and_preserve_on_contacted(
    outbound_repo: OutboundRepository,
) -> None:
    """Optional contact_name/email/linkedin_url persist and survive mark_account_contacted."""
    t0 = datetime(2026, 12, 1, 9, 0, tzinfo=UTC)
    t1 = datetime(2026, 12, 29, 9, 0, tzinfo=UTC)
    acc = _make_account(
        account_id="acc_with_contact",
        domain="contact-ssp.fr",
        contact_name="Camille Laurent",
        contact_email="Camille.Laurent@contact-ssp.fr",
        contact_linkedin_url="https://www.linkedin.com/in/camille-laurent/",
        created_at=t0,
    )
    outbound_repo.upsert_account(acc)

    loaded = outbound_repo.list_accounts(archetype="SSP")
    assert len(loaded) == 1
    assert loaded[0].contact_name == "Camille Laurent"
    assert loaded[0].contact_email == "camille.laurent@contact-ssp.fr"
    assert loaded[0].contact_linkedin_url == "https://www.linkedin.com/in/camille-laurent/"

    marked = outbound_repo.mark_account_contacted("acc_with_contact", contacted_at=t1)
    assert marked is not None
    assert marked.last_contacted_at == t1
    assert marked.contact_name == "Camille Laurent"
    assert marked.contact_email == "camille.laurent@contact-ssp.fr"
    assert marked.contact_linkedin_url == "https://www.linkedin.com/in/camille-laurent/"


def test_emitted_urls_idempotency_and_run_date_validation(
    outbound_repo: OutboundRepository,
) -> None:
    """Emitted URLs merge idempotently across runs and reject malformed run_date strings."""
    assert outbound_repo.get_emitted_urls() == frozenset()

    url_1 = "https://www.georisques.gouv.fr/doc/site1.pdf"
    url_2 = "https://www.georisques.gouv.fr/doc/site2.pdf"
    url_3 = "https://www.georisques.gouv.fr/doc/site3.pdf"

    outbound_repo.record_emitted_urls([url_1, f"  {url_2}  ", ""], run_date="2026-12-22")
    assert outbound_repo.get_emitted_urls() == frozenset({url_1, url_2})

    # Re-recording existing URLs alongside new ones via a one-shot generator merges cleanly.
    outbound_repo.record_emitted_urls((u for u in (url_2, url_3)), run_date="2026-12-29")
    assert outbound_repo.get_emitted_urls() == frozenset({url_1, url_2, url_3})

    for bad_date in ("", "2026/12/29", "2026-13-40", "not-a-date"):
        with pytest.raises(ValidationError):
            outbound_repo.record_emitted_urls([url_1], run_date=bad_date)


def test_dinum_cache_ttl_and_mutation_isolation(outbound_repo: OutboundRepository) -> None:
    """DINUM cache enforces inclusive TTL expiry and isolates caller dict mutations."""
    siren = "552081317"
    cached_at = date(2026, 12, 1)
    profile: dict[str, Any] = {
        "siren": siren,
        "nom_complet": "EXEMPLE INDUSTRIE SAS",
        "categorie_entreprise": "ETI",
        "nombre_etablissements_ouverts": 12,
        "tags": ["MULTI_SITE"],
    }

    assert outbound_repo.get_dinum_cache(siren, as_of_date=cached_at) is None

    outbound_repo.set_dinum_cache(siren, profile, cached_at=cached_at)
    # Mutating caller's original dict must not corrupt repository state.
    profile["tags"].append("MUTATED")

    # Day 0 and exact Day 30 boundary remain valid.
    hit_day0 = outbound_repo.get_dinum_cache(siren, as_of_date=cached_at, ttl_days=30)
    assert hit_day0 is not None
    assert hit_day0["tags"] == ["MULTI_SITE"]
    hit_day0["tags"].append("MUTATED_READ")

    hit_day30 = outbound_repo.get_dinum_cache(
        siren,
        as_of_date=date(2026, 12, 31),
        ttl_days=30,
    )
    assert hit_day30 is not None
    assert hit_day30["tags"] == ["MULTI_SITE"]

    # Day 31 exceeds 30-day TTL and returns None.
    assert outbound_repo.get_dinum_cache(siren, as_of_date=date(2027, 1, 1), ttl_days=30) is None

    # Custom shorter TTL also enforced cleanly.
    assert (
        outbound_repo.get_dinum_cache(siren, as_of_date=date(2026, 12, 8), ttl_days=7) is not None
    )
    assert outbound_repo.get_dinum_cache(siren, as_of_date=date(2026, 12, 9), ttl_days=7) is None

    with pytest.raises(ValidationError):
        outbound_repo.get_dinum_cache(siren, as_of_date=cached_at, ttl_days=-1)

    # Unsupported non-Firestore values in DINUM cache profiles are rejected consistently.
    with pytest.raises(ValidationError):
        outbound_repo.set_dinum_cache(siren, {"bad": object()}, cached_at=cached_at)

    # Overwriting an expired entry refreshes TTL cleanly.
    outbound_repo.set_dinum_cache(
        siren, {"siren": siren, "refreshed": True}, cached_at=date(2027, 1, 1)
    )
    refreshed = outbound_repo.get_dinum_cache(siren, as_of_date=date(2027, 1, 10), ttl_days=30)
    assert refreshed == {"siren": siren, "refreshed": True}


@pytest.mark.parametrize(
    "bad_id",
    [
        "",
        " ",
        "../outbound_state/weekly_cursor",
        "lead/subcollection/doc",
        "lead\\escape",
        ".",
        "..",
        "lead..id",
        "__name__",
        "lead\x00null",
        "lead with spaces",
        " lead_padded ",
        "a" * 129,
    ],
)
def test_path_traversal_and_malformed_ids_rejected(
    outbound_repo: OutboundRepository,
    bad_id: str,
) -> None:
    """Both backends reject Firestore path-traversal and malformed document IDs."""
    now = datetime(2026, 12, 29, 10, 0, tzinfo=UTC)

    with pytest.raises(ValidationError):
        outbound_repo.get_lead(bad_id)
    with pytest.raises(ValidationError):
        outbound_repo.update_lead_status(bad_id, "SENT_T1", now=now)
    with pytest.raises(ValidationError):
        outbound_repo.delete_lead(bad_id)
    with pytest.raises(ValidationError):
        outbound_repo.mark_account_contacted(bad_id, contacted_at=now)
    with pytest.raises(ValidationError):
        outbound_repo.get_dinum_cache(bad_id, as_of_date=date(2026, 12, 29))
    with pytest.raises(ValidationError):
        outbound_repo.set_dinum_cache(bad_id, {"siren": "123456789"}, cached_at=date(2026, 12, 29))
    if 1 <= len(bad_id) <= 64:
        with pytest.raises(ValidationError):
            outbound_repo.upsert_lead(_make_lead(lead_id=bad_id))
        with pytest.raises(ValidationError):
            outbound_repo.upsert_account(_make_account(account_id=bad_id))


def test_siren_strict_nine_digits_validation(outbound_repo: OutboundRepository) -> None:
    """DINUM cache rejects non-9-digit SIREN keys including slashes or non-digits."""
    for bad_siren in ("12345678", "1234567890", "12345678A", "123456789/x", "../552081317"):
        with pytest.raises(ValidationError):
            outbound_repo.get_dinum_cache(bad_siren, as_of_date=date(2026, 12, 29))
        with pytest.raises(ValidationError):
            outbound_repo.set_dinum_cache(
                bad_siren,
                {"siren": "552081317"},
                cached_at=date(2026, 12, 29),
            )


# ---------------------------------------------------------------------------
# Backend-Specific Guarantees (Concurrency, Collection Layout, Lazy Client)
# ---------------------------------------------------------------------------


def test_memory_repo_thread_safety() -> None:
    """MemoryOutboundRepository handles concurrent writes and URL merges safely."""
    repo = MemoryOutboundRepository()
    now = datetime(2026, 12, 29, 8, 0, tzinfo=UTC)

    def _worker(idx: int) -> None:
        lead = _make_lead(site_id=f"00090000{idx:02d}", score=50 + idx, created_at=now)
        repo.upsert_lead(lead)
        repo.record_emitted_urls(
            [f"https://www.georisques.gouv.fr/doc/concurrent_{idx}.pdf"],
            run_date="2026-12-29",
        )

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(_worker, range(20)))

    assert len(repo.list_leads(limit=50)) == 20
    assert len(repo.get_emitted_urls()) == 20


def test_firestore_collections_wire_format_lazy_client_and_error_wrapping(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Firestore uses locked collection names, wire-safe types, lazy client, and safe errors."""
    fake_client = _FakeFirestoreClient()
    repo = FirestoreOutboundRepository(client=fake_client)
    now = datetime(2026, 12, 29, 8, 0, tzinfo=UTC)

    lead = _make_lead(created_at=now, next_followup_date=date(2027, 1, 2))
    account = _make_account(created_at=now)
    repo.upsert_lead(lead)
    repo.upsert_account(account)
    repo.record_emitted_urls(["https://www.georisques.gouv.fr/doc/a.pdf"], run_date="2026-12-29")
    repo.set_dinum_cache("552081317", {"siren": "552081317"}, cached_at=date(2026, 12, 29))

    # Verify exact locked Firestore collection & cursor document names.
    assert lead.lead_id in fake_client._collections[COL_OUTBOUND_LEADS]
    assert account.account_id in fake_client._collections[COL_OUTBOUND_ACCOUNTS]
    assert DOC_WEEKLY_CURSOR in fake_client._collections[COL_OUTBOUND_STATE]
    assert "552081317" in fake_client._collections[COL_OUTBOUND_DINUM_CACHE]

    # Backwards compatibility: legacy Firestore account doc missing contact_* keys loads as None.
    fake_client._collections[COL_OUTBOUND_ACCOUNTS]["acc_legacy_doc"] = {
        "account_id": "acc_legacy_doc",
        "company_name": "Legacy Partner SA",
        "domain": "legacy-partner.fr",
        "archetype": "INSURANCE_BROKER",
        "target_role": "Souscripteur IARD",
        "mx_gateway": "GOOGLE",
        "status": "ACTIVE",
        "last_contacted_at": None,
        "created_at": now,
    }
    legacy_loaded = [a for a in repo.list_accounts() if a.account_id == "acc_legacy_doc"]
    assert len(legacy_loaded) == 1
    assert legacy_loaded[0].contact_name is None
    assert legacy_loaded[0].contact_email is None
    assert legacy_loaded[0].contact_linkedin_url is None

    raw_lead = fake_client._collections[COL_OUTBOUND_LEADS][lead.lead_id]
    assert isinstance(raw_lead["created_at"], datetime)
    assert raw_lead["created_at"].tzinfo == UTC
    assert raw_lead["next_followup_date"] == "2027-01-02"
    assert raw_lead["signal"]["act_date"] == "2026-12-18"

    # Lazy client initialization: __init__ must NOT instantiate google.cloud.firestore.Client.
    created_clients: list[tuple[str | None, str]] = []

    def _fake_client_ctor(*, project: str | None = None, database: str = "(default)") -> Any:
        created_clients.append((project, database))
        return _FakeFirestoreClient()

    monkeypatch.setattr("vigilsite.repositories.outbound_repo.firestore.Client", _fake_client_ctor)
    lazy_repo = FirestoreOutboundRepository(project="marble-fund", database="(default)")
    assert created_clients == []
    assert lazy_repo.get_emitted_urls() == frozenset()
    assert created_clients == [("marble-fund", "(default)")]
    # Subsequent operations reuse the cached client.
    assert lazy_repo.list_leads() == []
    assert len(created_clients) == 1

    # Low-level backend exceptions are wrapped without leaking secrets (both ops & txns).
    class _ExplodingClient:
        def collection(self, name: str) -> Any:
            raise RuntimeError("INTERNAL_FIRESTORE_SECRET_LEAK")

        def transaction(self) -> Any:
            raise RuntimeError("INTERNAL_FIRESTORE_TXN_SECRET")

    broken = FirestoreOutboundRepository(client=_ExplodingClient())
    with pytest.raises(VigilSiteError) as exc_info:
        broken.get_lead(lead.lead_id)
    assert "INTERNAL_FIRESTORE_SECRET_LEAK" not in str(exc_info.value)
    with pytest.raises(VigilSiteError) as txn_exc_info:
        broken.delete_lead(lead.lead_id)
    assert "INTERNAL_FIRESTORE_TXN_SECRET" not in str(txn_exc_info.value)
