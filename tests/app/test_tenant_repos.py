"""TDD test suite for MemoryTenantRepository and FirestoreTenantRepository.

Runs an identical behavioral and security contract suite across both the
thread-safe in-memory store and the Firestore transactional implementation
(backed by a strict fake Firestore client enforcing reads-before-writes and
atomic commit/rollback semantics).
"""

from __future__ import annotations

import copy
import hashlib
import secrets
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from vigilsite.domain.models import (
    AuditLogEntry,
    CanaryRequest,
    DiagnosticRunRecord,
    MagicTokenRecord,
    MemberSpec,
    SessionRecord,
)
from vigilsite.exceptions import (
    DomainWorkspaceCapError,
    ForbiddenError,
    InvalidOrExpiredTokenError,
    NotFoundError,
    QuotaExceededError,
    SwapCapExceededError,
    ValidationError,
    VigilSiteError,
    WorkspaceSuspendedError,
)
from vigilsite.repositories.firestore_tenant import FirestoreTenantRepository
from vigilsite.repositories.interfaces import TenantRepository
from vigilsite.repositories.memory_tenant import MemoryTenantRepository


def _sha256(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# Strict Fake Firestore Client (Exercises Real @firestore.transactional)
# ---------------------------------------------------------------------------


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
        self._client._collections.setdefault(self.collection_name, {})[self.id] = copy.deepcopy(
            data
        )

    def update(self, fields: dict[str, Any]) -> None:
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
            elif op_string == ">=":
                if actual is None or actual < expected:
                    return False
            elif op_string == ">":
                if actual is None or actual <= expected:
                    return False
            elif op_string == "<=":
                if actual is None or actual > expected:
                    return False
            elif op_string == "<":
                if actual is None or actual >= expected:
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
        self._id = retry_id or b"fake-txn-id"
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
        self._wrote = True
        self._ops.append(("set", ref, copy.deepcopy(data)))

    def update(self, ref: _FakeDocumentReference, fields: dict[str, Any]) -> None:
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
    """In-memory Firestore Client supporting transactions, queries, and CRUD."""

    def __init__(self) -> None:
        self._collections: dict[str, dict[str, dict[str, Any]]] = {}

    def collection(self, name: str) -> _FakeQuery:
        return _FakeQuery(self, name)

    def transaction(self) -> _FakeTransaction:
        return _FakeTransaction(self)


@pytest.fixture(params=["memory", "firestore"])
def tenant_repo(request: pytest.FixtureRequest) -> TenantRepository:
    """Parametrized fixture yielding both Memory and fake-backed Firestore repos."""
    if request.param == "memory":
        return MemoryTenantRepository()
    return FirestoreTenantRepository(client=_FakeFirestoreClient())


# ---------------------------------------------------------------------------
# Shared Contract Tests Across Both Repositories
# ---------------------------------------------------------------------------


def test_protocol_conformance(tenant_repo: TenantRepository) -> None:
    """Both implementations conform to the runtime-checkable TenantRepository protocol."""
    assert isinstance(tenant_repo, TenantRepository)


def test_magic_token_lifecycle_and_replay_protection(tenant_repo: TenantRepository) -> None:
    """GET does not consume; POST consumes atomically once; expired/replayed fail."""
    now = datetime(2026, 12, 20, 10, 0, tzinfo=UTC)
    token_hash = _sha256("secret-magic-token-1")
    record = MagicTokenRecord(
        token_sha256=token_hash,
        email_canonical="alice@acme.fr",
        created_at=now,
        expires_at=now + timedelta(minutes=15),
        request_ip_hash=_sha256("198.51.100.1"),
    )
    tenant_repo.create_magic_token(record)

    # Anti-Safe-Links GET does not consume.
    peeked = tenant_repo.get_magic_token(token_hash)
    assert peeked is not None
    assert peeked.consumed_at is None

    # First consume succeeds.
    consumed = tenant_repo.consume_magic_token(token_hash, now=now + timedelta(minutes=2))
    assert consumed.consumed_at == now + timedelta(minutes=2)

    # Replay fails.
    with pytest.raises(InvalidOrExpiredTokenError):
        tenant_repo.consume_magic_token(token_hash, now=now + timedelta(minutes=3))

    # Expired token fails.
    expired_hash = _sha256("secret-magic-token-expired")
    tenant_repo.create_magic_token(
        MagicTokenRecord(
            token_sha256=expired_hash,
            email_canonical="alice@acme.fr",
            created_at=now,
            expires_at=now + timedelta(minutes=15),
        )
    )
    with pytest.raises(InvalidOrExpiredTokenError):
        tenant_repo.consume_magic_token(expired_hash, now=now + timedelta(minutes=16))

    # Unknown token fails.
    with pytest.raises(InvalidOrExpiredTokenError):
        tenant_repo.consume_magic_token(_sha256("unknown"), now=now)


def test_session_lifecycle_and_scoped_revocation(tenant_repo: TenantRepository) -> None:
    """Sessions support sliding touch, idempotent revoke, user/workspace revocation."""
    now = datetime(2026, 12, 20, 10, 0, tzinfo=UTC)
    u1, ws1, _ = tenant_repo.get_or_create_user_and_workspace(
        email_canonical="alice@corp-a.fr",
        email_masked="a***@corp-a.fr",
        domain="corp-a.fr",
        now=now,
    )
    u2, ws2, _ = tenant_repo.get_or_create_user_and_workspace(
        email_canonical="bob@corp-b.fr",
        email_masked="b***@corp-b.fr",
        domain="corp-b.fr",
        now=now,
    )

    s1 = SessionRecord(
        session_id_hash=_sha256("sess-1"),
        user_id=u1.user_id,
        workspace_id=ws1.workspace_id,
        csrf_secret=secrets.token_urlsafe(16),
        created_at=now,
        expires_at=now + timedelta(days=14),
    )
    s2 = SessionRecord(
        session_id_hash=_sha256("sess-2"),
        user_id=u1.user_id,
        workspace_id=ws1.workspace_id,
        csrf_secret=secrets.token_urlsafe(16),
        created_at=now,
        expires_at=now + timedelta(days=14),
    )
    s3 = SessionRecord(
        session_id_hash=_sha256("sess-3"),
        user_id=u2.user_id,
        workspace_id=ws2.workspace_id,
        csrf_secret=secrets.token_urlsafe(16),
        created_at=now,
        expires_at=now + timedelta(days=14),
    )
    for sess in (s1, s2, s3):
        tenant_repo.create_session(sess)

    # Touch extends expires_at.
    extended = now + timedelta(days=20)
    tenant_repo.touch_session(s1.session_id_hash, new_expires_at=extended)
    fetched = tenant_repo.get_session(s1.session_id_hash)
    assert fetched is not None
    assert fetched.expires_at == extended

    # Single revoke is idempotent.
    tenant_repo.revoke_session(s1.session_id_hash, now=now + timedelta(hours=1))
    tenant_repo.revoke_session(s1.session_id_hash, now=now + timedelta(hours=2))
    revoked_s1 = tenant_repo.get_session(s1.session_id_hash)
    assert revoked_s1 is not None and revoked_s1.revoked_at is not None

    # Revoking ws1 sessions revokes s2 only and never touches ws2 (s3).
    count = tenant_repo.revoke_workspace_sessions(ws1.workspace_id, now=now + timedelta(hours=3))
    assert count == 1
    still_valid = tenant_repo.get_session(s3.session_id_hash)
    assert still_valid is not None and still_valid.is_valid_at(now + timedelta(hours=4))


def test_domain_two_free_workspace_cap_and_preprovisioned_paid_member(
    tenant_repo: TenantRepository,
) -> None:
    """Enforces 2 free workspaces per corporate domain while allowing paid members."""
    now = datetime(2026, 12, 20, 10, 0, tzinfo=UTC)

    u1, ws1, is_new_1 = tenant_repo.get_or_create_user_and_workspace(
        email_canonical="alice@acme.fr",
        email_masked="a***@acme.fr",
        domain="acme.fr",
        free_domain_cap=2,
        now=now,
    )
    assert is_new_1 is True
    assert tenant_repo.count_free_workspaces_for_domain("acme.fr") == 1

    # Existing member re-login does not create a second workspace.
    u1_again, ws1_again, is_new_again = tenant_repo.get_or_create_user_and_workspace(
        email_canonical="ALICE@acme.fr",
        email_masked="a***@acme.fr",
        domain="acme.fr",
        free_domain_cap=2,
        now=now + timedelta(minutes=5),
    )
    assert is_new_again is False
    assert u1_again.user_id == u1.user_id
    assert ws1_again.workspace_id == ws1.workspace_id
    assert u1_again.last_login_at == now + timedelta(minutes=5)

    # Second free workspace for acme.fr succeeds.
    _, ws2, is_new_2 = tenant_repo.get_or_create_user_and_workspace(
        email_canonical="bob@acme.fr",
        email_masked="b***@acme.fr",
        domain="acme.fr",
        free_domain_cap=2,
        now=now + timedelta(minutes=10),
    )
    assert is_new_2 is True
    assert ws2.workspace_id != ws1.workspace_id
    assert tenant_repo.count_free_workspaces_for_domain("acme.fr") == 2

    # Third free workspace for acme.fr fails with DomainWorkspaceCapError.
    with pytest.raises(DomainWorkspaceCapError):
        tenant_repo.get_or_create_user_and_workspace(
            email_canonical="carol@acme.fr",
            email_masked="c***@acme.fr",
            domain="acme.fr",
            free_domain_cap=2,
            now=now + timedelta(minutes=15),
        )
    assert tenant_repo.get_user_by_email("carol@acme.fr") is None

    # Upgrade ws1 to paid and pre-provision dave@acme.fr as a member:
    # dave can log in directly into ws1 even while domain has free workspaces.
    tenant_repo.admin_update_workspace(
        ws1.workspace_id,
        tier="essentiel",
        siret_limit=25,
        member_limit=3,
        status="active",
        gate_j90_qualified=False,
        internal_note="Pilot",
        members=[
            MemberSpec(
                email_canonical="alice@acme.fr",
                email_masked="a***@acme.fr",
                domain="acme.fr",
            ),
            MemberSpec(
                email_canonical="dave@acme.fr",
                email_masked="d***@acme.fr",
                domain="acme.fr",
            ),
        ],
        now=now + timedelta(minutes=20),
    )
    dave, dave_ws, dave_is_new = tenant_repo.get_or_create_user_and_workspace(
        email_canonical="dave@acme.fr",
        email_masked="d***@acme.fr",
        domain="acme.fr",
        free_domain_cap=2,
        now=now + timedelta(minutes=25),
    )
    assert dave_is_new is False
    assert dave_ws.workspace_id == ws1.workspace_id
    assert dave.last_login_at == now + timedelta(minutes=25)


def test_cross_tenant_watchlist_isolation_and_counts(tenant_repo: TenantRepository) -> None:
    """Watchlists, swap events, and members are strictly isolated per workspace_id."""
    now = datetime(2026, 12, 20, 10, 0, tzinfo=UTC)
    u_a, ws_a, _ = tenant_repo.get_or_create_user_and_workspace(
        email_canonical="a@alpha.fr",
        email_masked="a***@alpha.fr",
        domain="alpha.fr",
        now=now,
    )
    u_b, ws_b, _ = tenant_repo.get_or_create_user_and_workspace(
        email_canonical="b@beta.fr",
        email_masked="b***@beta.fr",
        domain="beta.fr",
        now=now,
    )

    tenant_repo.add_watchlist_entry_atomic(ws_a.workspace_id, "0003802000", u_a.user_id, now=now)
    tenant_repo.add_watchlist_entry_atomic(ws_a.workspace_id, "0003801387", u_a.user_id, now=now)
    tenant_repo.add_watchlist_entry_atomic(ws_b.workspace_id, "0003900272", u_b.user_id, now=now)

    assert {e.site_id for e in tenant_repo.list_watchlist(ws_a.workspace_id)} == {
        "0003802000",
        "0003801387",
    }
    assert {e.site_id for e in tenant_repo.list_watchlist(ws_b.workspace_id)} == {"0003900272"}
    assert tenant_repo.get_watchlist_entry(ws_b.workspace_id, "0003802000") is None
    assert tenant_repo.get_watchlist_entry(ws_a.workspace_id, "0003900272") is None

    # Workspace B cannot remove Workspace A's entry.
    with pytest.raises(NotFoundError):
        tenant_repo.remove_watchlist_entry_atomic(
            ws_b.workspace_id,
            "0003802000",
            swap_limit_30d=2,
            typo_grace_seconds=120,
            typo_grace_uses_per_window=1,
            window_days=30,
            now=now + timedelta(minutes=5),
        )

    counts = tenant_repo.count_watchlist_by_workspace()
    assert counts[ws_a.workspace_id] == 2
    assert counts[ws_b.workspace_id] == 1


def test_five_siret_cap_and_batch_all_or_nothing_rollback(tenant_repo: TenantRepository) -> None:
    """Single and batch watchlist inserts enforce siret_limit atomically without partial writes."""
    now = datetime(2026, 12, 20, 10, 0, tzinfo=UTC)
    user, ws, _ = tenant_repo.get_or_create_user_and_workspace(
        email_canonical="ops@usine.fr",
        email_masked="o***@usine.fr",
        domain="usine.fr",
        now=now,
    )

    # Batch add 3 sites succeeds.
    added, total = tenant_repo.add_watchlist_entries_atomic(
        ws.workspace_id,
        ["0003800001", "0003800002", "0003800003", "0003800002"],
        user.user_id,
        now=now,
    )
    assert len(added) == 3
    assert total == 3

    # Batch add of 3 MORE sites would total 6 > 5 -> must raise QuotaExceededError with ZERO writes.
    with pytest.raises(QuotaExceededError) as exc_info:
        tenant_repo.add_watchlist_entries_atomic(
            ws.workspace_id,
            ["0003800004", "0003800005", "0003800006"],
            user.user_id,
            now=now + timedelta(seconds=10),
        )
    assert exc_info.value.limit == 5
    assert tenant_repo.count_watchlist(ws.workspace_id) == 3
    assert tenant_repo.get_watchlist_entry(ws.workspace_id, "0003800004") is None

    # Adding 2 more reaches exact cap of 5.
    tenant_repo.add_watchlist_entry_atomic(ws.workspace_id, "0003800004", user.user_id, now=now)
    tenant_repo.add_watchlist_entry_atomic(ws.workspace_id, "0003800005", user.user_id, now=now)
    assert tenant_repo.count_watchlist(ws.workspace_id) == 5

    # Re-adding existing site is idempotent even at full quota.
    existing, count_after = tenant_repo.add_watchlist_entry_atomic(
        ws.workspace_id,
        "0003800005",
        user.user_id,
        now=now + timedelta(seconds=5),
    )
    assert existing.site_id == "0003800005"
    assert count_after == 5

    # 6th distinct site rejected.
    with pytest.raises(QuotaExceededError):
        tenant_repo.add_watchlist_entry_atomic(
            ws.workspace_id,
            "0003800006",
            user.user_id,
            now=now + timedelta(seconds=10),
        )


def test_swap_cap_30d_and_typo_grace_window(tenant_repo: TenantRepository) -> None:
    """Enforces 2 swaps / 30 days plus 1x <=120s typo grace per rolling window."""
    t0 = datetime(2026, 12, 1, 10, 0, tzinfo=UTC)
    user, ws, _ = tenant_repo.get_or_create_user_and_workspace(
        email_canonical="qse@industrie.fr",
        email_masked="q***@industrie.fr",
        domain="industrie.fr",
        now=t0,
    )
    for idx in range(1, 6):
        tenant_repo.add_watchlist_entry_atomic(
            ws.workspace_id,
            f"000380000{idx}",
            user.user_id,
            now=t0,
        )

    # Removal #1 at +60s -> uses 1x typo grace (does not count toward 2 swaps).
    ev1 = tenant_repo.remove_watchlist_entry_atomic(
        ws.workspace_id,
        "0003800001",
        swap_limit_30d=2,
        typo_grace_seconds=120,
        typo_grace_uses_per_window=1,
        window_days=30,
        now=t0 + timedelta(seconds=60),
    )
    assert ev1.is_typo_grace is True

    # Removal #2 at +90s -> typo grace already used once in window, so consumes Swap #1.
    ev2 = tenant_repo.remove_watchlist_entry_atomic(
        ws.workspace_id,
        "0003800002",
        swap_limit_30d=2,
        typo_grace_seconds=120,
        typo_grace_uses_per_window=1,
        window_days=30,
        now=t0 + timedelta(seconds=90),
    )
    assert ev2.is_typo_grace is False

    # Removal #3 at +5 min -> consumes Swap #2.
    ev3 = tenant_repo.remove_watchlist_entry_atomic(
        ws.workspace_id,
        "0003800003",
        swap_limit_30d=2,
        typo_grace_seconds=120,
        typo_grace_uses_per_window=1,
        window_days=30,
        now=t0 + timedelta(minutes=5),
    )
    assert ev3.is_typo_grace is False

    # Removal #4 within 30d window -> blocked by SwapCapExceededError; entry remains watched!
    with pytest.raises(SwapCapExceededError) as exc_info:
        tenant_repo.remove_watchlist_entry_atomic(
            ws.workspace_id,
            "0003800004",
            swap_limit_30d=2,
            typo_grace_seconds=120,
            typo_grace_uses_per_window=1,
            window_days=30,
            now=t0 + timedelta(days=10),
        )
    assert exc_info.value.limit == 2
    assert tenant_repo.get_watchlist_entry(ws.workspace_id, "0003800004") is not None

    # After 31 days rolling window expires -> removal succeeds again!
    ev4 = tenant_repo.remove_watchlist_entry_atomic(
        ws.workspace_id,
        "0003800004",
        swap_limit_30d=2,
        typo_grace_seconds=120,
        typo_grace_uses_per_window=1,
        window_days=30,
        now=t0 + timedelta(days=31),
    )
    assert ev4.is_typo_grace is False
    assert tenant_repo.get_watchlist_entry(ws.workspace_id, "0003800004") is None


def test_admin_update_revokes_removed_members_and_suspended_workspace(
    tenant_repo: TenantRepository,
) -> None:
    """Admin member removal revokes only removed user; suspension revokes all sessions."""
    now = datetime(2026, 12, 20, 10, 0, tzinfo=UTC)
    alice, ws, _ = tenant_repo.get_or_create_user_and_workspace(
        email_canonical="alice@team.fr",
        email_masked="a***@team.fr",
        domain="team.fr",
        now=now,
    )

    # Upgrade to essentiel with Alice + Bob.
    ws_paid, members, _ = tenant_repo.admin_update_workspace(
        ws.workspace_id,
        tier="essentiel",
        siret_limit=25,
        member_limit=3,
        status="active",
        gate_j90_qualified=True,
        internal_note="Converted",
        members=[
            MemberSpec(
                email_canonical="alice@team.fr",
                email_masked="a***@team.fr",
                domain="team.fr",
            ),
            MemberSpec(
                email_canonical="bob@team.fr",
                email_masked="b***@team.fr",
                domain="team.fr",
            ),
        ],
        now=now + timedelta(minutes=1),
    )
    assert ws_paid.tier == "essentiel"
    assert len(members) == 2

    bob = tenant_repo.get_user_by_email("bob@team.fr")
    assert bob is not None

    # Paid workspace can enable daily digest.
    ws_daily = tenant_repo.update_workspace_digest(
        ws.workspace_id,
        digest_enabled=True,
        digest_freq="daily",
        now=now + timedelta(minutes=2),
    )
    assert ws_daily.digest_freq == "daily"

    # Active sessions for both Alice and Bob.
    alice_sess = SessionRecord(
        session_id_hash=_sha256("alice-s1"),
        user_id=alice.user_id,
        workspace_id=ws.workspace_id,
        csrf_secret=secrets.token_urlsafe(16),
        created_at=now,
        expires_at=now + timedelta(days=14),
    )
    bob_sess = SessionRecord(
        session_id_hash=_sha256("bob-s1"),
        user_id=bob.user_id,
        workspace_id=ws.workspace_id,
        csrf_secret=secrets.token_urlsafe(16),
        created_at=now,
        expires_at=now + timedelta(days=14),
    )
    tenant_repo.create_session(alice_sess)
    tenant_repo.create_session(bob_sess)

    # Remove Bob via admin_update_workspace -> Bob's session revoked immediately, Alice stays valid.
    _, remaining_members, revoked = tenant_repo.admin_update_workspace(
        ws.workspace_id,
        tier="essentiel",
        siret_limit=25,
        member_limit=3,
        status="active",
        gate_j90_qualified=True,
        internal_note="Removed Bob",
        members=[
            MemberSpec(
                email_canonical="alice@team.fr",
                email_masked="a***@team.fr",
                domain="team.fr",
            ),
        ],
        now=now + timedelta(minutes=5),
    )
    assert revoked == 1
    assert len(remaining_members) == 1
    bob_after = tenant_repo.get_session(bob_sess.session_id_hash)
    alice_after = tenant_repo.get_session(alice_sess.session_id_hash)
    assert bob_after is not None and bob_after.revoked_at is not None
    assert alice_after is not None and alice_after.revoked_at is None

    # Suspending workspace revokes Alice's active session and blocks watchlist writes.
    ws_susp, _, revoked_susp = tenant_repo.admin_update_workspace(
        ws.workspace_id,
        tier="free",
        siret_limit=5,
        member_limit=1,
        status="suspended",
        gate_j90_qualified=False,
        internal_note="Abuse",
        now=now + timedelta(minutes=10),
    )
    assert revoked_susp == 1
    assert ws_susp.status == "suspended"
    # Downgrading to free forces weekly digest frequency.
    assert ws_susp.digest_freq == "weekly"
    alice_susp = tenant_repo.get_session(alice_sess.session_id_hash)
    assert alice_susp is not None and alice_susp.revoked_at is not None

    with pytest.raises(WorkspaceSuspendedError):
        tenant_repo.add_watchlist_entry_atomic(
            ws.workspace_id,
            "0003802000",
            alice.user_id,
            now=now + timedelta(minutes=11),
        )

    # Validation checks on member_limit / empty members.
    with pytest.raises(ValidationError):
        tenant_repo.admin_update_workspace(
            ws.workspace_id,
            tier="free",
            siret_limit=5,
            member_limit=1,
            status="active",
            gate_j90_qualified=False,
            internal_note="",
            members=[],
            now=now + timedelta(minutes=12),
        )


def test_rgpd_delete_free_workspace_only(tenant_repo: TenantRepository) -> None:
    """Self-serve RGPD deletion purges free workspaces & sessions, forbids paid tiers."""
    now = datetime(2026, 12, 20, 10, 0, tzinfo=UTC)
    u_free, ws_free, _ = tenant_repo.get_or_create_user_and_workspace(
        email_canonical="solo@free-corp.fr",
        email_masked="s***@free-corp.fr",
        domain="free-corp.fr",
        now=now,
    )
    u_paid, ws_paid, _ = tenant_repo.get_or_create_user_and_workspace(
        email_canonical="lead@paid-corp.fr",
        email_masked="l***@paid-corp.fr",
        domain="paid-corp.fr",
        now=now,
    )
    tenant_repo.admin_update_workspace(
        ws_paid.workspace_id,
        tier="portfolio",
        siret_limit=100,
        member_limit=5,
        status="active",
        gate_j90_qualified=True,
        internal_note="Paid",
        now=now,
    )

    # Paid workspace cannot be self-serve deleted.
    with pytest.raises(ForbiddenError):
        tenant_repo.delete_free_workspace_atomic(
            ws_paid.workspace_id,
            now=now + timedelta(minutes=1),
        )
    assert tenant_repo.get_workspace(ws_paid.workspace_id) is not None

    # Populate free workspace with watchlist, swap event, session, and audit log.
    tenant_repo.add_watchlist_entry_atomic(
        ws_free.workspace_id,
        "0003802000",
        u_free.user_id,
        now=now,
    )
    tenant_repo.add_watchlist_entry_atomic(
        ws_free.workspace_id,
        "0003801387",
        u_free.user_id,
        now=now,
    )
    tenant_repo.remove_watchlist_entry_atomic(
        ws_free.workspace_id,
        "0003801387",
        swap_limit_30d=2,
        typo_grace_seconds=120,
        typo_grace_uses_per_window=1,
        window_days=30,
        now=now + timedelta(minutes=5),
    )
    free_sess = SessionRecord(
        session_id_hash=_sha256("free-sess-1"),
        user_id=u_free.user_id,
        workspace_id=ws_free.workspace_id,
        csrf_secret=secrets.token_urlsafe(16),
        created_at=now,
        expires_at=now + timedelta(days=14),
    )
    tenant_repo.create_session(free_sess)
    tenant_repo.append_audit_log(
        AuditLogEntry(
            entry_id="aud_1",
            actor_user_id=u_free.user_id,
            actor_masked_email=u_free.email_masked,
            workspace_id=ws_free.workspace_id,
            action="RGPD_DELETE_FREE_WORKSPACE",
            summary="User deleted free workspace",
            created_at=now + timedelta(minutes=6),
        )
    )

    revoked_count = tenant_repo.delete_free_workspace_atomic(
        ws_free.workspace_id,
        now=now + timedelta(minutes=6),
    )
    assert revoked_count == 1
    assert tenant_repo.get_workspace(ws_free.workspace_id) is None
    assert tenant_repo.list_watchlist(ws_free.workspace_id) == []
    assert tenant_repo.list_workspace_members(ws_free.workspace_id) == []
    assert (
        tenant_repo.list_recent_swap_events(ws_free.workspace_id, since=now - timedelta(days=1))
        == []
    )
    assert tenant_repo.count_free_workspaces_for_domain("free-corp.fr") == 0
    revoked_sess = tenant_repo.get_session(free_sess.session_id_hash)
    assert revoked_sess is not None and revoked_sess.revoked_at is not None
    # Audit log preserved for compliance traceability.
    assert len(tenant_repo.list_audit_logs(workspace_id=ws_free.workspace_id)) == 1
    # Paid workspace untouched.
    assert tenant_repo.get_user(u_paid.user_id) is not None


def test_canary_requests_and_digest_free_restriction(tenant_repo: TenantRepository) -> None:
    """Canary signals filter cleanly and free workspaces cannot enable daily digests."""
    now = datetime(2026, 12, 20, 10, 0, tzinfo=UTC)
    _, ws, _ = tenant_repo.get_or_create_user_and_workspace(
        email_canonical="buyer@corp.fr",
        email_masked="b***@corp.fr",
        domain="corp.fr",
        now=now,
    )

    with pytest.raises(ValidationError):
        tenant_repo.update_workspace_digest(
            ws.workspace_id,
            digest_enabled=True,
            digest_freq="daily",
            now=now,
        )

    req = CanaryRequest(
        request_id="req_001",
        workspace_id=ws.workspace_id,
        user_masked_email="b***@corp.fr",
        event_type="UPGRADE_REQUEST",
        status="new",
        payload_summary="Demande Portefeuille 100 SIRET",
        suggested_tier="portfolio",
        created_at=now,
    )
    tenant_repo.create_canary_request(req)
    listed = tenant_repo.list_canary_requests(status="new", event_type="UPGRADE_REQUEST")
    assert [r.request_id for r in listed] == ["req_001"]

    updated = tenant_repo.update_canary_request_status(
        "req_001",
        status="done",
        now=now + timedelta(hours=1),
    )
    assert updated.status == "done"
    assert tenant_repo.list_canary_requests(status="new") == []

    with pytest.raises(NotFoundError):
        tenant_repo.update_canary_request_status(
            "req_missing",
            status="done",
            now=now + timedelta(hours=2),
        )


def test_unlimited_swaps_and_membership_lookups_and_admin_conflicts(
    tenant_repo: TenantRepository,
) -> None:
    """Enterprise unlimited swaps, membership queries, and cross-tenant member guardrails."""
    now = datetime(2026, 12, 20, 10, 0, tzinfo=UTC)
    u1, ws1, _ = tenant_repo.get_or_create_user_and_workspace(
        email_canonical="ops@ent-a.fr",
        email_masked="o***@ent-a.fr",
        domain="ent-a.fr",
        now=now,
    )
    _, ws2, _ = tenant_repo.get_or_create_user_and_workspace(
        email_canonical="ops@ent-b.fr",
        email_masked="o***@ent-b.fr",
        domain="ent-b.fr",
        now=now,
    )

    # Membership lookups.
    mem_by_uid = tenant_repo.get_membership_for_user(u1.user_id)
    mem_by_email = tenant_repo.get_membership_by_email("OPS@ent-a.fr")
    assert mem_by_uid is not None and mem_by_uid.workspace_id == ws1.workspace_id
    assert mem_by_email is not None and mem_by_email.user_id == u1.user_id

    # Admin cannot hijack a member who already belongs to another workspace.
    with pytest.raises(ValidationError):
        tenant_repo.admin_update_workspace(
            ws1.workspace_id,
            tier="enterprise",
            siret_limit=500,
            member_limit=15,
            status="active",
            gate_j90_qualified=True,
            internal_note="",
            members=[
                MemberSpec(
                    email_canonical="ops@ent-a.fr",
                    email_masked="o***@ent-a.fr",
                    domain="ent-a.fr",
                ),
                MemberSpec(
                    email_canonical="ops@ent-b.fr",
                    email_masked="o***@ent-b.fr",
                    domain="ent-b.fr",
                ),
            ],
            now=now,
        )

    # Unlimited swaps (swap_limit_30d=None) permit removing > 2 sites in one day.
    for i in range(4):
        tenant_repo.add_watchlist_entry_atomic(
            ws1.workspace_id,
            f"000380900{i}",
            u1.user_id,
            now=now,
        )
    for i in range(4):
        tenant_repo.remove_watchlist_entry_atomic(
            ws1.workspace_id,
            f"000380900{i}",
            swap_limit_30d=None,
            typo_grace_seconds=120,
            typo_grace_uses_per_window=1,
            window_days=30,
            now=now + timedelta(minutes=10 + i),
        )
    assert tenant_repo.count_watchlist(ws1.workspace_id) == 0
    assert tenant_repo.get_workspace(ws2.workspace_id) is not None

    # Revoking user sessions with workspace_id=None revokes across all sessions for user.
    sess = SessionRecord(
        session_id_hash=_sha256("u1-global-sess"),
        user_id=u1.user_id,
        workspace_id=ws1.workspace_id,
        csrf_secret=secrets.token_urlsafe(16),
        created_at=now,
        expires_at=now + timedelta(days=14),
    )
    tenant_repo.create_session(sess)
    assert tenant_repo.revoke_user_sessions(u1.user_id, now=now + timedelta(hours=1)) == 1
    assert tenant_repo.get_session(sess.session_id_hash) is not None
    revoked = tenant_repo.get_session(sess.session_id_hash)
    assert revoked is not None and revoked.revoked_at is not None

    with pytest.raises(NotFoundError):
        tenant_repo.delete_free_workspace_atomic("ws_nonexistent", now=now)


def test_diagnostic_runs_parity_idor_and_rgpd_purge(tenant_repo: TenantRepository) -> None:
    """Memory and Firestore enforce identical CRUD, IDOR isolation, and RGPD purge on runs."""
    now = datetime(2026, 12, 29, 14, 0, 0, tzinfo=UTC)
    u1, ws1, _ = tenant_repo.get_or_create_user_and_workspace(
        email_canonical="alice@diag-parity.fr",
        email_masked="a***@diag-parity.fr",
        domain="diag-parity.fr",
        now=now,
    )
    _, ws2, _ = tenant_repo.get_or_create_user_and_workspace(
        email_canonical="bob@diag-other.fr",
        email_masked="b***@diag-other.fr",
        domain="diag-other.fr",
        now=now,
    )

    run1 = DiagnosticRunRecord(
        run_id="diag_1111111111111111",
        workspace_id=ws1.workspace_id,
        created_by_user_id=u1.user_id,
        created_at=now - timedelta(days=2),
        label="Ancien bilan",
        filename="old.csv",
        total_rows=30,
        valid_sirets_count=30,
        matched_icpe_count=15,
        hq_siren_detected_count=2,
        invalid_count=0,
        unknown_count=13,
        risk_suppressed_below_min_batch=False,
        apmd_active_count=4,
        overdue_count=2,
        suspension_risk_count=1,
        lifted_count=2,
    )
    run2 = DiagnosticRunRecord(
        run_id="diag_2222222222222222",
        workspace_id=ws1.workspace_id,
        created_by_user_id=u1.user_id,
        created_at=now,
        label="Dernier bilan",
        filename="new.csv",
        total_rows=12,
        valid_sirets_count=12,
        matched_icpe_count=6,
        hq_siren_detected_count=1,
        invalid_count=0,
        unknown_count=5,
        risk_suppressed_below_min_batch=True,
    )
    tenant_repo.create_diagnostic_run(run1)
    tenant_repo.create_diagnostic_run(run2)

    listed = tenant_repo.list_diagnostic_runs(ws1.workspace_id)
    assert [r.run_id for r in listed] == [run2.run_id, run1.run_id]
    assert tenant_repo.list_diagnostic_runs(ws2.workspace_id) == []

    # Cross-tenant get & delete fail closed.
    assert tenant_repo.get_diagnostic_run(ws2.workspace_id, run1.run_id) is None
    with pytest.raises(NotFoundError):
        tenant_repo.delete_diagnostic_run(ws2.workspace_id, run1.run_id)
    assert tenant_repo.get_diagnostic_run(ws1.workspace_id, run1.run_id) is not None

    # Owner delete succeeds; RGPD workspace deletion purges remaining diagnostic runs.
    tenant_repo.delete_diagnostic_run(ws1.workspace_id, run1.run_id)
    assert [r.run_id for r in tenant_repo.list_diagnostic_runs(ws1.workspace_id)] == [run2.run_id]
    tenant_repo.delete_free_workspace_atomic(ws1.workspace_id, now=now + timedelta(minutes=5))
    assert tenant_repo.list_diagnostic_runs(ws1.workspace_id) == []


# ---------------------------------------------------------------------------
# Backend-Specific Tests (Concurrency, Demo Seed, TTL Types, Error Wrapping)
# ---------------------------------------------------------------------------


def test_memory_repo_thread_safety_and_seed_demo_data() -> None:
    """MemoryTenantRepository enforces atomic token consume and quota under concurrency."""
    repo = MemoryTenantRepository()
    now = datetime(2026, 12, 20, 10, 0, tzinfo=UTC)

    token_hash = _sha256("concurrent-magic-token")
    repo.create_magic_token(
        MagicTokenRecord(
            token_sha256=token_hash,
            email_canonical="race@corp.fr",
            created_at=now,
            expires_at=now + timedelta(minutes=15),
        )
    )

    def _try_consume(_: int) -> bool:
        try:
            repo.consume_magic_token(token_hash, now=now + timedelta(seconds=1))
            return True
        except InvalidOrExpiredTokenError:
            return False

    with ThreadPoolExecutor(max_workers=8) as pool:
        outcomes = list(pool.map(_try_consume, range(8)))
    assert outcomes.count(True) == 1
    assert outcomes.count(False) == 7

    # Concurrent SIRET additions against 5-SIRET cap.
    user, ws, _ = repo.get_or_create_user_and_workspace(
        email_canonical="race@corp.fr",
        email_masked="r***@corp.fr",
        domain="corp.fr",
        now=now,
    )

    def _try_add(i: int) -> bool:
        try:
            repo.add_watchlist_entry_atomic(
                ws.workspace_id,
                f"00038001{i:02d}",
                user.user_id,
                now=now,
            )
            return True
        except QuotaExceededError:
            return False

    with ThreadPoolExecutor(max_workers=10) as pool:
        add_outcomes = list(pool.map(_try_add, range(10)))
    assert add_outcomes.count(True) == 5
    assert repo.count_watchlist(ws.workspace_id) == 5

    # Explicit demo seeder populates realistic workspaces without auto-running in __init__.
    demo_repo = MemoryTenantRepository()
    assert demo_repo.list_workspaces() == []
    seeded = demo_repo.seed_demo_data(now=now)
    assert "free_workspace_id" in seeded
    assert "paid_workspace_id" in seeded
    assert len(demo_repo.list_workspaces()) >= 2


def test_firestore_ttl_datetime_fields_and_error_sanitization() -> None:
    """Firestore stores native UTC datetimes for TTL and never leaks internal errors."""
    fake_client = _FakeFirestoreClient()
    repo = FirestoreTenantRepository(client=fake_client)
    now = datetime(2026, 12, 20, 10, 0, tzinfo=UTC)

    token_hash = _sha256("ttl-token")
    repo.create_magic_token(
        MagicTokenRecord(
            token_sha256=token_hash,
            email_canonical="ttl@corp.fr",
            created_at=now,
            expires_at=now + timedelta(minutes=15),
        )
    )
    raw_token_doc = fake_client._collections["magic_tokens"][token_hash]
    assert isinstance(raw_token_doc["expires_at"], datetime)
    assert raw_token_doc["expires_at"].tzinfo == UTC

    class _ExplodingClient:
        def collection(self, name: str) -> Any:
            raise RuntimeError("INTERNAL_FIRESTORE_SECRET_PROJECT_LEAK")

    broken_repo = FirestoreTenantRepository(client=_ExplodingClient())
    with pytest.raises(VigilSiteError) as exc_info:
        broken_repo.get_workspace("ws_123")
    assert "INTERNAL_FIRESTORE_SECRET_PROJECT_LEAK" not in str(exc_info.value)
