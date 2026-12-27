#!/usr/bin/env python3
"""Pure Python 3 standard-library reference reader for Canonical Memory Spec v1.0.

Zero third-party dependencies, zero Node.js/SQLite/Kith runtime dependencies.
Designed to satisfy the 2056 Survival Acceptance Criterion.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Any

SUPPORTED_MAJOR_VERSION = 1
SUPPORTED_CRITICAL_EXTENSIONS: frozenset[str] = frozenset()
KNOWN_OPTIONAL_EXTENSIONS: frozenset[str] = frozenset({"delegation.v1"})
CANONICAL_SENSITIVITIES: frozenset[str] = frozenset({"public", "private", "sensitive"})
LEGACY_SENSITIVITY_MAP: dict[str, str] = {"work": "private"}
SEMVER_RE = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$"
)
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
FORBIDDEN_GRANT_FILES = ("memory_grants.jsonl", "grants.jsonl")
JSONL_FILES = (
    "identities.jsonl",
    "events.jsonl",
    "memories.jsonl",
    "relations.jsonl",
    "artifacts.jsonl",
    "changes.jsonl",
    "tombstones.jsonl",
    "gaps.jsonl",
    "constraints.jsonl",
    "contexts.jsonl",
    "invocations.jsonl",
    "capture_owners.jsonl",
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_text(text: str) -> str:
    return sha256_bytes(text.encode("utf-8"))


def normalize_digest(raw: str) -> str:
    value = raw.strip().lower()
    if value.startswith("sha256:"):
        value = value[7:]
    return value


def normalize_sensitivity(raw: Any) -> tuple[str, bool, str | None]:
    if raw is None:
        return "private", False, None
    if isinstance(raw, str):
        val = raw.strip()
        if val in CANONICAL_SENSITIVITIES:
            return val, False, None
        if val in LEGACY_SENSITIVITY_MAP:
            return LEGACY_SENSITIVITY_MAP[val], True, None
    return "private", False, f"invalid sensitivity {raw!r}; expected public, private, or sensitive"


def parse_iso_utc(raw: str) -> datetime:
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def parse_json_object_field(value: Any, field_name: str, ctx: str) -> tuple[dict[str, Any] | None, str | None]:
    if value is None:
        return None, None
    if isinstance(value, dict):
        return value, None
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return None, None
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError as exc:
            return None, f"{ctx}: invalid JSON in {field_name}: {exc}"
        if parsed is None:
            return None, None
        if not isinstance(parsed, dict):
            return None, f"{ctx}: {field_name} must decode to a JSON object or null"
        return parsed, None
    return None, f"{ctx}: {field_name} must be a JSON string, object, or null"


def parse_json_list_field(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(x) for x in value]
    if isinstance(value, str) and value.strip():
        try:
            parsed = json.loads(value)
            if isinstance(parsed, list):
                return [str(x) for x in parsed]
        except json.JSONDecodeError:
            return []
    return []


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    rows: list[dict[str, Any]] = []
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        parsed = json.loads(line)
        if not isinstance(parsed, dict):
            raise ValueError(f"{path.name}:{lineno}: row must be a JSON object")
        rows.append(parsed)
    return rows


def check_semver_major(version: Any) -> tuple[bool, str | None]:
    if not isinstance(version, str):
        return False, f"manifest.formatVersion must be a SemVer string, got {type(version).__name__}"
    match = SEMVER_RE.match(version)
    if not match:
        return False, f"manifest.formatVersion is not valid SemVer: {version!r}"
    major = int(match.group(1))
    if major != SUPPORTED_MAJOR_VERSION:
        return (
            False,
            f"Unsupported formatVersion major {major} ({version!r}); "
            f"this reader supports major version {SUPPORTED_MAJOR_VERSION}.x.y only",
        )
    return True, None


def inspect_extensions(
    obj: dict[str, Any],
    ctx: str,
    errors: list[str],
    unknown_optional: set[str],
) -> None:
    for ext_field in ("extensions_json", "extensions"):
        if ext_field in obj:
            parsed, err = parse_json_object_field(obj.get(ext_field), ext_field, ctx)
            if err:
                errors.append(err)
            elif parsed:
                for key in parsed.keys():
                    if key not in KNOWN_OPTIONAL_EXTENSIONS:
                        unknown_optional.add(key)

    for crit_field in ("critical_extensions_json", "critical_extensions"):
        if crit_field in obj:
            parsed, err = parse_json_object_field(obj.get(crit_field), crit_field, ctx)
            if err:
                errors.append(err)
            elif parsed:
                for ns in sorted(parsed.keys()):
                    if ns not in SUPPORTED_CRITICAL_EXTENSIONS:
                        errors.append(
                            f"{ctx}: unknown critical_extensions namespace {ns!r} (fail-closed reject)"
                        )


def build_identity_map(identities: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    by_id: dict[str, dict[str, Any]] = {}
    for row in identities:
        iid = row.get("identity_id")
        if isinstance(iid, str) and iid:
            by_id[iid] = row
    return by_id


def resolve_identity(
    identity_id: str | None,
    by_id: dict[str, dict[str, Any]],
) -> tuple[str | None, list[str], str | None]:
    if not identity_id:
        return identity_id, [], None
    chain = [identity_id]
    seen = {identity_id}
    current = identity_id
    while True:
        row = by_id.get(current)
        if not row:
            return current, chain, None
        target = row.get("merged_into_id")
        if not target:
            return current, chain, None
        if not isinstance(target, str):
            return current, chain, f"Identity {current!r} has non-string merged_into_id"
        if target in seen:
            return current, chain, f"Cyclic identity merge redirect detected involving {target!r}"
        seen.add(target)
        chain.append(target)
        current = target


def load_bundle(archive_dir: Path) -> tuple[dict[str, Any], dict[str, list[dict[str, Any]]]]:
    manifest_path = archive_dir / "manifest.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Missing manifest.json in {archive_dir}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if not isinstance(manifest, dict):
        raise ValueError("manifest.json must be a JSON object")
    data: dict[str, list[dict[str, Any]]] = {}
    for filename in JSONL_FILES:
        file_path = archive_dir / filename
        if file_path.is_file():
            data[filename] = read_jsonl(file_path)
        else:
            data[filename] = []
    return manifest, data


def build_tombstone_set(tombstones: list[dict[str, Any]]) -> set[tuple[str, str]]:
    out: set[tuple[str, str]] = set()
    for row in tombstones:
        owner_id = row.get("owner_id")
        key_hash = row.get("key_hash")
        if isinstance(owner_id, str) and isinstance(key_hash, str):
            out.add((owner_id, key_hash.lower()))
    return out


def build_tombstone_index(
    tombstones: list[dict[str, Any]],
) -> dict[tuple[str, str], list[dict[str, Any]]]:
    out: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for row in tombstones:
        owner_id = row.get("owner_id")
        key_hash = row.get("key_hash")
        if isinstance(owner_id, str) and isinstance(key_hash, str):
            out.setdefault((owner_id, key_hash.lower()), []).append(row)
    return out


def tombstone_row_matches_candidate(
    tomb_row: dict[str, Any],
    cand_origin_hash: str | None,
    cand_turn_hash: str | None,
) -> bool:
    kind = _norm_id_part(tomb_row.get("key_kind"))
    if not kind or kind in ("primary", "canonical_msg"):
        return True
    tomb_origin = _norm_id_part(tomb_row.get("origin_msg_hash"))
    if tomb_origin:
        tomb_origin = tomb_origin.lower()
    if kind == "canonical_turn_body":
        if tomb_origin and cand_origin_hash and tomb_origin != cand_origin_hash:
            return False
        return True
    if kind == "canonical_utterance":
        if tomb_origin and cand_origin_hash and tomb_origin != cand_origin_hash:
            return False
        tomb_turn = _norm_id_part(tomb_row.get("turn_hash"))
        if tomb_turn:
            tomb_turn = tomb_turn.lower()
        if tomb_turn and cand_turn_hash and tomb_turn != cand_turn_hash:
            return False
        return True
    return True


CHAT_STREAM_KINDS: frozenset[str] = frozenset({
    "chat.user",
    "chat.assistant",
    "user_message",
    "assistant_reply",
    "assistant_note",
    "message.user",
    "message.assistant",
})


def _norm_id_part(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    trimmed = value.strip()
    return trimmed if trimmed else None


def _norm_occurred_at_utc(value: Any) -> str | None:
    raw = _norm_id_part(value)
    if not raw:
        return None
    try:
        dt = parse_iso_utc(raw)
        return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"
    except Exception:
        return raw


def _norm_utterance_body(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    normalized = value.replace("\r\n", "\n").strip()
    return normalized if normalized else None


def is_event_tombstoned(
    ev: dict[str, Any],
    tomb_lookup: dict[tuple[str, str], list[dict[str, Any]]] | set[tuple[str, str]],
) -> bool:
    owner_id = _norm_id_part(ev.get("owner_id"))
    if not owner_id:
        return False
    origin_msg_id = _norm_id_part(ev.get("origin_message_id"))
    turn_id = _norm_id_part(ev.get("turn_id"))
    cand_origin_hash = sha256_text(origin_msg_id) if origin_msg_id else None
    cand_turn_hash = sha256_text(turn_id) if turn_id else None

    hashes: list[str] = []
    source_id = _norm_id_part(ev.get("source_id"))
    source_event_id = _norm_id_part(ev.get("source_event_id"))
    if source_id and source_event_id:
        hashes.append(sha256_text(f"{owner_id}|{source_id}|{source_event_id}"))

    conv_id = _norm_id_part(ev.get("conversation_id"))
    actor_raw = _norm_id_part(ev.get("actor"))
    if conv_id and actor_raw:
        actor = actor_raw.lower()
        norm_body = _norm_utterance_body(ev.get("body"))
        body_hash = sha256_text(norm_body) if norm_body else None
        if origin_msg_id:
            hashes.append(sha256_text(f"{owner_id}|canonical_msg|{conv_id}|{origin_msg_id}|{actor}"))
        if turn_id and body_hash:
            kind_raw = (_norm_id_part(ev.get("kind")) or "chat").lower()
            channel = "chat" if kind_raw in CHAT_STREAM_KINDS else kind_raw
            hashes.append(sha256_text(f"{owner_id}|canonical_turn|{conv_id}|{turn_id}|{actor}|{channel}|{body_hash}"))
        norm_at = _norm_occurred_at_utc(ev.get("occurred_at"))
        if norm_at and body_hash:
            hashes.append(sha256_text(f"{owner_id}|canonical_utterance|{conv_id}|{norm_at}|{actor}|{body_hash}"))

    if isinstance(tomb_lookup, set):
        return any((owner_id, h) in tomb_lookup for h in hashes)
    for h in hashes:
        rows = tomb_lookup.get((owner_id, h))
        if rows and any(
            tombstone_row_matches_candidate(r, cand_origin_hash, cand_turn_hash)
            for r in rows
        ):
            return True
    return False


def build_event_liveness(
    data: dict[str, list[dict[str, Any]]],
    tombstones: list[dict[str, Any]],
) -> tuple[set[tuple[str, str]], set[tuple[str, str]], set[tuple[str, str]]]:
    tomb_set = build_tombstone_set(tombstones)
    tomb_index = build_tombstone_index(tombstones)
    tomb_event_targets: set[tuple[str, str]] = set()
    for row in tombstones:
        if row.get("target_kind") == "event" and isinstance(row.get("owner_id"), str) and isinstance(row.get("target_id"), str):
            tomb_event_targets.add((row["owner_id"], row["target_id"]))
    deleted_event_keys: set[tuple[str, str]] = set(tomb_event_targets)
    alive_event_keys: set[tuple[str, str]] = set()
    for ev in data["events.jsonl"]:
        key = (str(ev.get("owner_id", "")), str(ev.get("event_id", "")))
        if ev.get("deleted_at") is not None or key in tomb_event_targets or is_event_tombstoned(ev, tomb_index):
            deleted_event_keys.add(key)
        else:
            alive_event_keys.add(key)
    return tomb_set, deleted_event_keys, alive_event_keys


def is_claim_excluded(
    claim: dict[str, Any],
    tomb_set: set[tuple[str, str]],
    deleted_event_keys: set[tuple[str, str]],
    alive_event_keys: set[tuple[str, str]],
) -> bool:
    if is_claim_tombstoned(claim, tomb_set) or claim.get("status") in ("withdrawn", "quarantined"):
        return True
    owner_id = str(claim.get("owner_id", ""))
    src_ids = parse_json_list_field(claim.get("source_event_ids_json"))
    for eid in src_ids:
        key = (owner_id, eid)
        if key in deleted_event_keys or key not in alive_event_keys:
            return True
    return False


def merge_tombstones(
    archive_tombstones: list[dict[str, Any]],
    external_tombstones_path: Path | None,
) -> list[dict[str, Any]]:
    if external_tombstones_path is None:
        return archive_tombstones
    return [*archive_tombstones, *read_jsonl(external_tombstones_path.resolve())]


def is_claim_tombstoned(claim: dict[str, Any], tomb_set: set[tuple[str, str]]) -> bool:
    owner_id = str(claim.get("owner_id", ""))
    memory_id = str(claim.get("memory_id", ""))
    revision = claim.get("revision")
    whole_hash = sha256_text(f"{owner_id}|memory|{memory_id}")
    if (owner_id, whole_hash) in tomb_set:
        return True
    if revision is not None:
        rev_hash = sha256_text(f"{owner_id}|memory|{memory_id}|r{int(revision)}")
        if (owner_id, rev_hash) in tomb_set:
            return True
    return False


def verify_bundle(archive_dir: Path) -> dict[str, Any]:
    resolved = archive_dir.resolve()
    errors: list[str] = []
    warnings: list[str] = []
    unknown_optional: set[str] = set()

    try:
        manifest, data = load_bundle(resolved)
    except Exception as exc:
        return {
            "ok": False,
            "archiveDir": str(resolved),
            "formatVersion": None,
            "dataset_id": None,
            "epoch": None,
            "generation_id": None,
            "snapshotSeq": 0,
            "errors": [str(exc)],
            "warnings": [],
            "unknownOptionalExtensions": [],
            "counts": {},
        }

    ok_ver, ver_err = check_semver_major(manifest.get("formatVersion"))
    if not ok_ver and ver_err:
        errors.append(ver_err)

    dataset_id = manifest.get("dataset_id")
    epoch = manifest.get("epoch")
    generation_id = manifest.get("generation_id")
    if not isinstance(dataset_id, str) or not dataset_id.strip():
        errors.append("manifest.dataset_id must be a non-empty string")
    if not isinstance(epoch, int) or isinstance(epoch, bool) or epoch < 1:
        errors.append("manifest.epoch must be an integer >= 1")
    if generation_id is not None and (not isinstance(generation_id, str) or not generation_id.strip()):
        errors.append("manifest.generation_id must be a non-empty string when present")

    inspect_extensions(manifest, "manifest.json", errors, unknown_optional)

    manifest_files = manifest.get("files")
    if not isinstance(manifest_files, list):
        errors.append("manifest.files must be an array")
        manifest_files = []

    listed_paths: set[str] = set()
    for entry in manifest_files:
        if not isinstance(entry, dict):
            errors.append("manifest.files contains non-object entry")
            continue
        rel = entry.get("path")
        expected_bytes = entry.get("bytes")
        expected_sha = entry.get("sha256")
        if not isinstance(rel, str) or not rel:
            errors.append("manifest.files entry missing path")
            continue
        rel_path = Path(rel)
        if rel_path.is_absolute() or ".." in rel_path.parts:
            errors.append(f"Unsafe path in manifest.files: {rel!r}")
            continue
        listed_paths.add(rel.replace("\\", "/"))
        full = resolved / rel_path
        if not full.is_file():
            errors.append(f"Missing file listed in manifest: {rel}")
            continue
        raw_bytes = full.read_bytes()
        if len(raw_bytes) != expected_bytes:
            errors.append(
                f"Size mismatch for {rel}: expected {expected_bytes}, got {len(raw_bytes)}"
            )
        elif not isinstance(expected_sha, str) or sha256_bytes(raw_bytes) != expected_sha.lower():
            errors.append(f"SHA-256 mismatch for {rel}")

    for forbidden in FORBIDDEN_GRANT_FILES:
        if forbidden in listed_paths or (resolved / forbidden).exists():
            errors.append(f"Short-lived operational grant file must never be exported: {forbidden}")

    blobs_dir = resolved / "blobs"
    if blobs_dir.exists():
        for blob_file in sorted(blobs_dir.rglob("*")):
            if blob_file.is_file():
                rel = blob_file.relative_to(resolved).as_posix()
                if rel not in listed_paths:
                    errors.append(f"Unlisted stray blob file in blobs/: {rel}")

    mirror = manifest.get("mirror")
    snap_path = resolved / "snapshot.db"
    if snap_path.exists():
        if isinstance(mirror, dict):
            raw_snap = snap_path.read_bytes()
            if len(raw_snap) != mirror.get("bytes"):
                errors.append(
                    f"Size mismatch for snapshot.db: expected {mirror.get('bytes')}, got {len(raw_snap)}"
                )
            elif sha256_bytes(raw_snap) != str(mirror.get("sha256", "")).lower():
                errors.append("SHA-256 mismatch for snapshot.db")
    elif mirror is not None:
        warnings.append("Optional snapshot.db mirror listed in manifest but absent; verified canonical JSONL + blobs")

    legacy_work_sensitivity_count = 0
    for filename in JSONL_FILES:
        for idx, row in enumerate(data[filename], start=1):
            inspect_extensions(row, f"{filename}:{idx}", errors, unknown_optional)
            if filename in ("events.jsonl", "memories.jsonl", "artifacts.jsonl", "identities.jsonl") and "sensitivity" in row:
                _norm, is_legacy, sens_err = normalize_sensitivity(row.get("sensitivity"))
                if sens_err:
                    errors.append(f"{filename}:{idx}: {sens_err}")
                elif is_legacy:
                    legacy_work_sensitivity_count += 1

    tomb_set, deleted_event_keys, _alive_event_keys = build_event_liveness(data, data["tombstones.jsonl"])
    tomb_index = build_tombstone_index(data["tombstones.jsonl"])

    for art in data["artifacts.jsonl"]:
        aid = art.get("artifact_id", "<unknown>")
        raw_digest = str(art.get("digest", ""))
        digest = normalize_digest(raw_digest)
        if not SHA256_HEX_RE.match(digest):
            errors.append(f"Artifact {aid}: invalid SHA-256 digest {raw_digest!r}")
            continue
        if art.get("deleted_at") is not None:
            continue
        rel = f"blobs/{digest[:2]}/{digest}"
        if rel not in listed_paths:
            errors.append(f"Artifact {aid}: blob not listed in manifest.files ({rel})")
            continue
        full = resolved / rel
        if not full.is_file():
            errors.append(f"Artifact {aid}: missing blob file ({rel})")
            continue
        blob_bytes = full.read_bytes()
        if len(blob_bytes) != art.get("bytes"):
            errors.append(f"Artifact {aid}: blob size mismatch ({len(blob_bytes)} != {art.get('bytes')})")
        if sha256_bytes(blob_bytes) != digest:
            errors.append(f"Artifact {aid}: blob SHA-256 does not match digest {digest}")

    for ev in data["events.jsonl"]:
        eid = ev.get("event_id", "<unknown>")
        deleted = ev.get("deleted_at") is not None or is_event_tombstoned(ev, tomb_index)
        if not deleted:
            continue
        for field in (
            "body",
            "metadata_json",
            "metadata",
            "extensions_json",
            "extensions",
            "critical_extensions_json",
            "critical_extensions",
        ):
            if ev.get(field) is not None:
                errors.append(
                    f"Oblivion leak on deleted event {eid}: field {field!r} must be null"
                )

    for claim in data["memories.jsonl"]:
        mid = claim.get("memory_id", "<unknown>")
        rev = claim.get("revision", "?")
        owner_id = str(claim.get("owner_id", ""))
        status = claim.get("status")
        tombstoned = is_claim_tombstoned(claim, tomb_set)
        forgotten = tombstoned or (
            status == "withdrawn" and claim.get("value") == "[deleted]"
        )
        if status == "quarantined":
            if claim.get("value") != "[quarantined]":
                errors.append(
                    f"Oblivion leak on quarantined claim {mid}@r{rev}: value must be '[quarantined]'"
                )
            for field in (
                "metadata_json",
                "metadata",
                "extensions_json",
                "extensions",
                "critical_extensions_json",
                "critical_extensions",
            ):
                if claim.get(field) is not None:
                    errors.append(
                        f"Oblivion leak on quarantined claim {mid}@r{rev}: field {field!r} must be null"
                    )
        if status != "withdrawn":
            for eid in parse_json_list_field(claim.get("source_event_ids_json")):
                if (owner_id, eid) in deleted_event_keys:
                    errors.append(
                        f"Oblivion leak on claim {mid}@r{rev}: references deleted/tombstoned source event {eid}"
                    )
        if not forgotten:
            continue
        if claim.get("value") != "[deleted]":
            errors.append(
                f"Oblivion leak on forgotten claim {mid}@r{rev}: value must be '[deleted]'"
            )
        if claim.get("subject") != "[deleted]":
            errors.append(
                f"Oblivion leak on forgotten claim {mid}@r{rev}: subject must be '[deleted]'"
            )
        if claim.get("subject_key") != f"deleted:{mid}":
            errors.append(
                f"Oblivion leak on forgotten claim {mid}@r{rev}: subject_key must be 'deleted:{mid}'"
            )
        for field in (
            "metadata_json",
            "metadata",
            "extensions_json",
            "extensions",
            "critical_extensions_json",
            "critical_extensions",
        ):
            if claim.get(field) is not None:
                errors.append(
                    f"Oblivion leak on forgotten claim {mid}@r{rev}: field {field!r} must be null"
                )

    for cst in data["constraints.jsonl"]:
        cid = cst.get("constraint_id", "<unknown>")
        owner_id = str(cst.get("owner_id", ""))
        src_eid = str(cst.get("source_event_id", ""))
        cst_forgotten = (
            (cst.get("status") == "withdrawn" and cst.get("summary") == "[deleted]")
            or (owner_id, src_eid) in deleted_event_keys
        )
        if not cst_forgotten:
            continue
        if cst.get("summary") != "[deleted]":
            errors.append(
                f"Oblivion leak on forgotten constraint {cid}: summary must be '[deleted]'"
            )
        if cst.get("action_key") != "deleted":
            errors.append(
                f"Oblivion leak on forgotten constraint {cid}: action_key must be 'deleted'"
            )

    id_map = build_identity_map(data["identities.jsonl"])
    for iid in sorted(id_map.keys()):
        target_id, _chain, cycle_err = resolve_identity(iid, id_map)
        if cycle_err:
            errors.append(cycle_err)
        elif target_id and target_id not in id_map:
            errors.append(f"Identity {iid!r} redirects to unknown identity {target_id!r}")

    if legacy_work_sensitivity_count > 0:
        warnings.append(
            f"Normalized {legacy_work_sensitivity_count} legacy 'work' sensitivity value(s) to 'private'"
        )
    if unknown_optional:
        warnings.append(
            "Preserved unknown optional extension namespace(s): "
            + ", ".join(sorted(unknown_optional))
        )

    return {
        "ok": len(errors) == 0,
        "archiveDir": str(resolved),
        "formatVersion": manifest.get("formatVersion"),
        "dataset_id": dataset_id,
        "epoch": epoch,
        "generation_id": generation_id,
        "snapshotSeq": manifest.get("snapshotSeq", 0),
        "errors": errors,
        "warnings": warnings,
        "unknownOptionalExtensions": sorted(unknown_optional),
        "counts": manifest.get("counts", {}),
    }


def _fail_closed_guard(manifest: dict[str, Any], data: dict[str, list[dict[str, Any]]]) -> list[str]:
    errors: list[str] = []
    dummy_optional: set[str] = set()
    ok_ver, ver_err = check_semver_major(manifest.get("formatVersion"))
    if not ok_ver and ver_err:
        errors.append(ver_err)
    inspect_extensions(manifest, "manifest.json", errors, dummy_optional)
    for filename in JSONL_FILES:
        for idx, row in enumerate(data[filename], start=1):
            inspect_extensions(row, f"{filename}:{idx}", errors, dummy_optional)
    return errors


def timeline_bundle(
    archive_dir: Path,
    owner: str | None = None,
    as_of: str | None = None,
    known_at: str | None = None,
    limit: int | None = None,
    tombstones_path: Path | None = None,
) -> dict[str, Any]:
    manifest, data = load_bundle(archive_dir.resolve())
    guard_errors = _fail_closed_guard(manifest, data)
    if guard_errors:
        return {"ok": False, "errors": guard_errors, "items": []}

    id_map = build_identity_map(data["identities.jsonl"])
    tombstones = merge_tombstones(data["tombstones.jsonl"], tombstones_path)
    _tomb_set, deleted_event_keys, _alive_event_keys = build_event_liveness(data, tombstones)
    as_of_dt = parse_iso_utc(as_of) if as_of else None
    known_at_dt = parse_iso_utc(known_at) if known_at else None

    items: list[dict[str, Any]] = []
    for ev in data["events.jsonl"]:
        if owner and ev.get("owner_id") != owner:
            continue
        if (str(ev.get("owner_id", "")), str(ev.get("event_id", ""))) in deleted_event_keys:
            continue
        occ_dt = parse_iso_utc(str(ev["occurred_at"]))
        rec_dt = parse_iso_utc(str(ev["recorded_at"]))
        if as_of_dt is not None and occ_dt > as_of_dt:
            continue
        if known_at_dt is not None and rec_dt > known_at_dt:
            continue
        work_id = ev.get("work_id")
        resolved_work, work_chain, _ = resolve_identity(work_id, id_map)
        src_id = ev.get("source_id")
        resolved_src, _, _ = resolve_identity(src_id, id_map)
        ext_val, _ = parse_json_object_field(ev.get("extensions_json"), "extensions_json", str(ev.get("event_id")))
        items.append({
            "event_id": ev.get("event_id"),
            "owner_id": ev.get("owner_id"),
            "kind": ev.get("kind"),
            "actor": ev.get("actor"),
            "body": ev.get("body"),
            "sensitivity": normalize_sensitivity(ev.get("sensitivity"))[0],
            "source_id": src_id,
            "resolved_source_id": resolved_src,
            "work_id": work_id,
            "resolved_work_id": resolved_work,
            "work_redirect_chain": work_chain if len(work_chain) > 1 else None,
            "occurred_at": ev.get("occurred_at"),
            "recorded_at": ev.get("recorded_at"),
            "seq": ev.get("seq"),
            "extensions": ext_val,
        })

    items.sort(key=lambda r: (parse_iso_utc(str(r["occurred_at"])), int(r["seq"]), str(r["event_id"])))
    if limit is not None:
        items = items[: max(0, limit)]

    return {
        "ok": True,
        "dataset_id": manifest.get("dataset_id"),
        "epoch": manifest.get("epoch"),
        "generation_id": manifest.get("generation_id"),
        "filters": {"owner": owner, "asOf": as_of, "knownAt": known_at, "limit": limit},
        "count": len(items),
        "items": items,
    }


def query_bundle(
    archive_dir: Path,
    term: str,
    owner: str | None = None,
    as_of: str | None = None,
    known_at: str | None = None,
    tombstones_path: Path | None = None,
) -> dict[str, Any]:
    manifest, data = load_bundle(archive_dir.resolve())
    guard_errors = _fail_closed_guard(manifest, data)
    if guard_errors:
        return {"ok": False, "errors": guard_errors, "claims": [], "events": []}

    id_map = build_identity_map(data["identities.jsonl"])
    tombstones = merge_tombstones(data["tombstones.jsonl"], tombstones_path)
    tomb_set, deleted_event_keys, alive_event_keys = build_event_liveness(data, tombstones)
    needle = term.strip().lower()
    as_of_dt = parse_iso_utc(as_of) if as_of else None
    known_at_dt = parse_iso_utc(known_at) if known_at else None

    matched_claims: list[dict[str, Any]] = []
    for claim in data["memories.jsonl"]:
        if owner and claim.get("owner_id") != owner:
            continue
        if is_claim_excluded(claim, tomb_set, deleted_event_keys, alive_event_keys):
            continue
        haystack = " ".join([
            str(claim.get("memory_id", "")),
            str(claim.get("subject_key", "")),
            str(claim.get("subject", "")),
            str(claim.get("value", "")),
        ]).lower()
        if needle not in haystack:
            continue

        valid_from = parse_iso_utc(str(claim["valid_from"]))
        valid_to = parse_iso_utc(str(claim["valid_to"])) if claim.get("valid_to") else None
        recorded_at = parse_iso_utc(str(claim["recorded_at"]))
        recorded_to = parse_iso_utc(str(claim["recorded_to"])) if claim.get("recorded_to") else None

        if as_of_dt is not None:
            if valid_from > as_of_dt:
                continue
            if valid_to is not None and as_of_dt >= valid_to:
                continue
        if known_at_dt is not None:
            if recorded_at > known_at_dt:
                continue
            if recorded_to is not None and known_at_dt >= recorded_to:
                continue
        elif as_of_dt is None:
            if recorded_to is not None:
                continue

        applies_to = claim.get("applies_to")
        resolved_scope, _, _ = resolve_identity(applies_to, id_map)
        matched_claims.append({
            "memory_id": claim.get("memory_id"),
            "revision": claim.get("revision"),
            "subject_key": claim.get("subject_key"),
            "subject": claim.get("subject"),
            "value": claim.get("value"),
            "applies_to": applies_to,
            "resolved_applies_to": resolved_scope,
            "sensitivity": normalize_sensitivity(claim.get("sensitivity"))[0],
            "basis": claim.get("basis"),
            "status": claim.get("status"),
            "valid_from": claim.get("valid_from"),
            "valid_to": claim.get("valid_to"),
            "recorded_at": claim.get("recorded_at"),
            "recorded_to": claim.get("recorded_to"),
            "source_event_ids": parse_json_list_field(claim.get("source_event_ids_json")),
            "artifact_ids": parse_json_list_field(claim.get("artifact_ids_json")),
        })

    matched_events: list[dict[str, Any]] = []
    for ev in data["events.jsonl"]:
        if owner and ev.get("owner_id") != owner:
            continue
        if (str(ev.get("owner_id", "")), str(ev.get("event_id", ""))) in deleted_event_keys:
            continue
        haystack = " ".join([
            str(ev.get("event_id", "")),
            str(ev.get("kind", "")),
            str(ev.get("body", "")),
        ]).lower()
        if needle not in haystack:
            continue
        occ_dt = parse_iso_utc(str(ev["occurred_at"]))
        rec_dt = parse_iso_utc(str(ev["recorded_at"]))
        if as_of_dt is not None and occ_dt > as_of_dt:
            continue
        if known_at_dt is not None and rec_dt > known_at_dt:
            continue
        work_id = ev.get("work_id")
        resolved_work, _, _ = resolve_identity(work_id, id_map)
        matched_events.append({
            "event_id": ev.get("event_id"),
            "kind": ev.get("kind"),
            "body": ev.get("body"),
            "sensitivity": normalize_sensitivity(ev.get("sensitivity"))[0],
            "work_id": work_id,
            "resolved_work_id": resolved_work,
            "occurred_at": ev.get("occurred_at"),
            "recorded_at": ev.get("recorded_at"),
        })

    matched_events.sort(key=lambda r: (parse_iso_utc(str(r["occurred_at"])), str(r["event_id"])))
    matched_claims.sort(key=lambda r: (str(r["memory_id"]), int(r["revision"])))

    return {
        "ok": True,
        "term": term,
        "dataset_id": manifest.get("dataset_id"),
        "epoch": manifest.get("epoch"),
        "generation_id": manifest.get("generation_id"),
        "filters": {"owner": owner, "asOf": as_of, "knownAt": known_at},
        "claimValues": [c["value"] for c in matched_claims],
        "claims": matched_claims,
        "events": matched_events,
    }


def _normalize_kind(raw: str) -> str:
    k = raw.strip().lower()
    if k == "memory":
        return "claim"
    return k


def trace_bundle(archive_dir: Path, kind: str, target_id: str, tombstones_path: Path | None = None) -> dict[str, Any]:
    manifest, data = load_bundle(archive_dir.resolve())
    guard_errors = _fail_closed_guard(manifest, data)
    if guard_errors:
        return {"ok": False, "errors": guard_errors}

    norm_kind = _normalize_kind(kind)
    id_map = build_identity_map(data["identities.jsonl"])
    tombstones = merge_tombstones(data["tombstones.jsonl"], tombstones_path)
    tomb_set, deleted_event_keys, alive_event_keys = build_event_liveness(data, tombstones)
    events_by_id = {
        str(e.get("event_id")): e
        for e in data["events.jsonl"]
        if (str(e.get("owner_id", "")), str(e.get("event_id", ""))) not in deleted_event_keys
    }
    artifacts_by_id = {str(a.get("artifact_id")): a for a in data["artifacts.jsonl"]}
    claims_by_id: dict[str, list[dict[str, Any]]] = {}
    for m in data["memories.jsonl"]:
        if is_claim_excluded(m, tomb_set, deleted_event_keys, alive_event_keys):
            continue
        claims_by_id.setdefault(str(m.get("memory_id")), []).append(m)

    root: Any = None
    redirect_chain: list[str] = []
    linked_event_ids: set[str] = set()
    linked_artifact_ids: set[str] = set()
    linked_claim_ids: set[str] = set()

    if norm_kind == "identity":
        resolved_id, redirect_chain, cycle_err = resolve_identity(target_id, id_map)
        if cycle_err:
            return {"ok": False, "errors": [cycle_err]}
        root = id_map.get(resolved_id or target_id)
        for eid, ev in events_by_id.items():
            if ev.get("work_id") in redirect_chain or ev.get("source_id") in redirect_chain:
                linked_event_ids.add(eid)
        for mid, revs in claims_by_id.items():
            if any(r.get("applies_to") in redirect_chain for r in revs):
                linked_claim_ids.add(mid)
    elif norm_kind == "event":
        root = events_by_id.get(target_id)
        if root:
            linked_artifact_ids.update(parse_json_list_field(root.get("artifact_ids_json")))
            work_id = root.get("work_id")
            if isinstance(work_id, str):
                _, redirect_chain, _ = resolve_identity(work_id, id_map)
    elif norm_kind == "claim":
        revs = claims_by_id.get(target_id, [])
        root = sorted(revs, key=lambda r: int(r.get("revision", 0))) if revs else None
        for r in revs:
            linked_event_ids.update(eid for eid in parse_json_list_field(r.get("source_event_ids_json")) if eid in events_by_id)
            linked_artifact_ids.update(parse_json_list_field(r.get("artifact_ids_json")))
    elif norm_kind == "artifact":
        root = artifacts_by_id.get(target_id)
    else:
        return {"ok": False, "errors": [f"Unsupported trace kind: {kind!r}"]}

    if root is None:
        return {"ok": False, "errors": [f"{norm_kind} {target_id!r} not found or excluded by tombstones"]}

    search_ids = {target_id, *redirect_chain}
    edges: list[dict[str, Any]] = []
    for rel in data["relations.jsonl"]:
        from_id = str(rel.get("from_id", ""))
        to_id = str(rel.get("to_id", ""))
        from_kind = _normalize_kind(str(rel.get("from_kind", "")))
        to_kind = _normalize_kind(str(rel.get("to_kind", "")))
        if from_kind == "event" and from_id not in events_by_id:
            continue
        if to_kind == "event" and to_id not in events_by_id:
            continue
        if from_kind == "claim" and from_id not in claims_by_id:
            continue
        if to_kind == "claim" and to_id not in claims_by_id:
            continue
        if from_id in search_ids or to_id in search_ids:
            edges.append(rel)
            if from_kind == "event":
                linked_event_ids.add(from_id)
            if to_kind == "event":
                linked_event_ids.add(to_id)
            if from_kind == "artifact":
                linked_artifact_ids.add(from_id)
            if to_kind == "artifact":
                linked_artifact_ids.add(to_id)
            if from_kind == "claim":
                linked_claim_ids.add(from_id)
            if to_kind == "claim":
                linked_claim_ids.add(to_id)

    return {
        "ok": True,
        "dataset_id": manifest.get("dataset_id"),
        "epoch": manifest.get("epoch"),
        "generation_id": manifest.get("generation_id"),
        "kind": norm_kind,
        "id": target_id,
        "redirectChain": redirect_chain if redirect_chain else None,
        "root": root,
        "relations": edges,
        "linkedEvents": [
            {
                "event_id": eid,
                "kind": events_by_id[eid].get("kind"),
                "occurred_at": events_by_id[eid].get("occurred_at"),
                "deleted_at": events_by_id[eid].get("deleted_at"),
                "body": events_by_id[eid].get("body"),
                "work_id": events_by_id[eid].get("work_id"),
                "resolved_work_id": resolve_identity(events_by_id[eid].get("work_id"), id_map)[0],
            }
            for eid in sorted(linked_event_ids)
            if eid in events_by_id
        ],
        "linkedArtifacts": [
            {
                "artifact_id": aid,
                "digest": artifacts_by_id[aid].get("digest"),
                "filename": artifacts_by_id[aid].get("filename"),
                "status": artifacts_by_id[aid].get("status"),
            }
            for aid in sorted(linked_artifact_ids)
            if aid in artifacts_by_id
        ],
        "linkedClaims": sorted(cid for cid in linked_claim_ids if cid in claims_by_id),
    }


def emit(payload: dict[str, Any], as_json: bool) -> None:
    if as_json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return
    if not payload.get("ok"):
        for err in payload.get("errors", []):
            print(f"ERROR: {err}", file=sys.stderr)
        return
    if "claimValues" in payload:
        print(f"Query {payload['term']!r} -> claims={payload['claimValues']}, events={len(payload['events'])}")
        for c in payload["claims"]:
            print(f"  CLAIM {c['memory_id']}@r{c['revision']} [{c['status']}] {c['subject']} = {c['value']}")
        for e in payload["events"]:
            print(f"  EVENT {e['event_id']} ({e['occurred_at']}) {e['body']}")
    elif "items" in payload:
        print(f"Timeline ({payload['count']} event(s)):")
        for item in payload["items"]:
            work_info = item["resolved_work_id"] or "-"
            if item.get("work_redirect_chain"):
                work_info = " -> ".join(item["work_redirect_chain"])
            print(f"  {item['occurred_at']} [{item['event_id']}] work={work_info} body={item['body']!r}")
    elif "relations" in payload:
        print(f"Trace {payload['kind']} {payload['id']}:")
        if payload.get("redirectChain"):
            print(f"  Redirects: {' -> '.join(payload['redirectChain'])}")
        print(f"  Relations: {len(payload['relations'])}, Events: {len(payload['linkedEvents'])}, Artifacts: {len(payload['linkedArtifacts'])}, Claims: {len(payload['linkedClaims'])}")
    else:
        gen = payload.get("generation_id")
        gen_suffix = f" generation={gen}" if gen else ""
        print(f"OK formatVersion={payload.get('formatVersion')} dataset={payload.get('dataset_id')} epoch={payload.get('epoch')}{gen_suffix}")
        for w in payload.get("warnings", []):
            print(f"WARN: {w}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Pure Python stdlib reference reader for Canonical Memory Spec v1.0"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_verify = sub.add_parser("verify", help="Verify bundle integrity, SemVer, extensions, and oblivion")
    p_verify.add_argument("archive_dir", type=Path)
    p_verify.add_argument("--json", action="store_true")

    p_timeline = sub.add_parser("timeline", help="List events chronologically with redirect resolution")
    p_timeline.add_argument("archive_dir", type=Path)
    p_timeline.add_argument("--owner", default=None)
    p_timeline.add_argument("--as-of", dest="as_of", default=None)
    p_timeline.add_argument("--known-at", dest="known_at", default=None)
    p_timeline.add_argument("--limit", type=int, default=None)
    p_timeline.add_argument("--tombstones", dest="tombstones", type=Path, default=None)
    p_timeline.add_argument("--json", action="store_true")

    p_query = sub.add_parser("query", help="Bitemporal query across claims and events")
    p_query.add_argument("archive_dir", type=Path)
    p_query.add_argument("term")
    p_query.add_argument("--owner", default=None)
    p_query.add_argument("--as-of", dest="as_of", default=None)
    p_query.add_argument("--known-at", dest="known_at", default=None)
    p_query.add_argument("--tombstones", dest="tombstones", type=Path, default=None)
    p_query.add_argument("--json", action="store_true")

    p_trace = sub.add_parser("trace", help="Trace provenance, artifacts, relations, and identity redirects")
    p_trace.add_argument("archive_dir", type=Path)
    p_trace.add_argument("kind")
    p_trace.add_argument("id")
    p_trace.add_argument("--tombstones", dest="tombstones", type=Path, default=None)
    p_trace.add_argument("--json", action="store_true")

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "verify":
        result = verify_bundle(args.archive_dir)
    elif args.command == "timeline":
        result = timeline_bundle(
            args.archive_dir,
            owner=args.owner,
            as_of=args.as_of,
            known_at=args.known_at,
            limit=args.limit,
            tombstones_path=args.tombstones,
        )
    elif args.command == "query":
        result = query_bundle(
            args.archive_dir,
            term=args.term,
            owner=args.owner,
            as_of=args.as_of,
            known_at=args.known_at,
            tombstones_path=args.tombstones,
        )
    elif args.command == "trace":
        result = trace_bundle(args.archive_dir, args.kind, args.id, tombstones_path=args.tombstones)
    else:
        return 2

    emit(result, as_json=args.json)
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
