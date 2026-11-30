# Copyright (c) 2026 Splunk Inc.
"""Check source progress using the SDK's real ES polling decorator."""

import importlib
import json
import re
import sys
from datetime import UTC, datetime, timedelta
from email.message import EmailMessage
from types import SimpleNamespace

import httpx2
import pytest
from soar_sdk.asset_state import AssetState
from soar_sdk.params import OnESPollParams


module = importlib.import_module("src.app")


def raw_email(identifier):
    message = EmailMessage()
    message["From"] = "sender@example.com"
    message["To"] = "recipient@example.com"
    message["Subject"] = identifier
    message.set_content("Synthetic checkpoint test")
    return message.as_bytes()


@pytest.fixture
def runtime(monkeypatch, mocker):
    app = module.app
    mocker.patch("soar_sdk.decorators._es_poll.sleep")
    asset = make_asset()
    saved = {}
    mocker.patch.object(
        app.actions_manager, "load_state", side_effect=lambda: dict(saved)
    )
    mocker.patch.object(app.actions_manager, "save_state", side_effect=saved.update)
    asset._ingest_state = AssetState(
        app.actions_manager, "ingest", "1", encrypted=False
    )
    monkeypatch.setattr(app, "_asset", asset, raising=False)
    monkeypatch.setattr(app, "_es_ingest_config", {"es_security_domain": "threat"})
    monkeypatch.setattr(app.soar_client, "MAX_BULK_FINDINGS", 2)
    monkeypatch.setitem(
        sys.modules,
        "es_poll_api",
        SimpleNamespace(get_es_context=lambda: ("https://es.example", "test-token")),
    )
    mocker.patch.object(app.actions_manager, "add_result")
    mocker.patch.object(
        app.soar_client, "get", side_effect=AssertionError("SOAR REST called")
    )
    mocker.patch.object(
        app.soar_client, "post", side_effect=AssertionError("SOAR REST called")
    )
    mocker.patch(
        "soar_sdk.decorators._es_poll._upload_poll_attachments",
        side_effect=lambda client, findings, *args: [[] for _ in findings],
    )
    context = SimpleNamespace(
        asset=asset,
        sent=[],
        creation_keys=[],
        failed=None,
        rows={},
        pages={},
        mime="valid",
    )
    for number in range(1, 7):
        identifier = f"mail-{number}"
        context.rows[identifier] = {
            "id": identifier,
            "subject": identifier,
            "receivedDateTime": (
                datetime(2026, 11, 13, tzinfo=UTC) + timedelta(minutes=number)
            ).isoformat(),
        }

    def create(_client, request):
        payload = json.loads(request.content)
        identifier = re.search(r"mail-\d+$", payload["rule_title"]).group()
        context.sent.append(identifier)
        context.creation_keys.append((identifier, payload["source_event_guid"]))
        if identifier == context.failed:
            return httpx2.Response(429)
        return httpx2.Response(201, json={"_time": "now", "finding_id": identifier})

    mocker.patch.object(httpx2.Client, "send", autospec=True, side_effect=create)
    mock_mailbox(context, mocker)
    return context


def test_same_message_reuses_es_guid_when_read_again(runtime):
    state = runtime.asset.ingest_state
    checkpoint = state.get_all()
    assert module.on_es_poll(OnESPollParams(container_count=1))

    # Simulate the original checkpoint being retained after an interrupted run.
    state.put_all(checkpoint)
    assert module.on_es_poll(OnESPollParams(container_count=1))

    first, second = runtime.creation_keys
    assert first == second


@pytest.mark.parametrize("manner", ["oldest first", "latest first"])
def test_failed_email_is_skipped_without_replaying_processed_mail(runtime, manner):
    context = runtime
    context.asset.ingest_manner = manner
    expected = expected_order(context)
    context.failed = expected[2]
    assert module.on_es_poll(OnESPollParams())
    # The SDK processes each batch concurrently, then retries failed items.
    assert sorted(context.sent[:2]) == sorted(expected[:2])
    assert sorted(context.sent[2:4]) == sorted(expected[2:4])
    assert context.sent[4:6] == [expected[2]] * 2
    assert sorted(context.sent[6:]) == sorted(expected[4:])
    result = module.app.actions_manager.add_result.call_args.args[0]
    assert result.get_summary()["failed"] == 1
    assert not context.asset.ingest_state.in_transaction
    context.failed = None
    context.sent.clear()
    assert module.on_es_poll(OnESPollParams())
    assert context.sent == []
    assert not context.asset.ingest_state.in_transaction


def test_equal_timestamps_retain_previously_checkpointed_ids(runtime):
    context = runtime
    context.asset.ingest_manner = "oldest first"
    timestamp = context.rows["mail-1"]["receivedDateTime"]
    context.rows = {
        key: {**value, "receivedDateTime": timestamp}
        for key, value in context.rows.items()
    }
    expected = expected_order(context)
    context.failed = expected[2]
    assert module.on_es_poll(OnESPollParams())
    context.failed = None
    context.sent.clear()
    assert module.on_es_poll(OnESPollParams())
    assert context.sent == []
    context.sent.clear()
    assert module.on_es_poll(OnESPollParams())
    assert context.sent == []


def make_asset():
    return module.Asset(
        url="https://ews.example/EWS",
        username="test@example.com",
        password="test-password",  # pragma: allowlist secret
        max_containers=50,
        ingest_time="created time",
    )


def expected_order(context):
    return sorted(
        context.rows,
        key=lambda key: context.rows[key]["receivedDateTime"],
        reverse=context.asset.ingest_manner == "latest first",
    )


def mock_mailbox(context, mocker):
    helper = mocker.Mock()
    helper.get_folder_id.return_value = "inbox"

    def find(*args):
        lower = context.asset.ingest_state.get("es_last_time", "")
        return {
            "m:RootFolder": {
                "t:Items": {
                    "t:Message": [
                        {
                            "t:ItemId": {"@Id": key},
                            "t:DateTimeCreated": row["receivedDateTime"],
                        }
                        for key, row in context.rows.items()
                        if row["receivedDateTime"] >= lower
                    ]
                }
            }
        }

    helper.make_rest_call.side_effect = find
    mocker.patch.object(module, "EWSHelper", return_value=helper)

    def mime(helper, identifier, version):
        if context.mime == "missing":
            return None, {"subject": identifier}
        if context.mime == "invalid":
            return "invalid MIME", {"subject": identifier}
        return raw_email(identifier).decode(), {"subject": identifier}

    mocker.patch.object(module, "_get_email_mime_content", side_effect=mime)


@pytest.mark.parametrize("kind", ["missing", "invalid"])
def test_fallback_findings_stage_progress_before_yield(runtime, mocker, kind):
    runtime.mime = kind
    if kind == "invalid":
        mocker.patch.object(
            module,
            "extract_email_data",
            side_effect=ValueError("Synthetic MIME failure"),
        )
    runtime.asset.ingest_manner = "oldest first"
    expected = expected_order(runtime)
    runtime.failed = expected[2]
    assert module.on_es_poll(OnESPollParams())
    runtime.failed = None
    runtime.sent.clear()
    assert module.on_es_poll(OnESPollParams())
    assert runtime.sent == []


def test_latest_first_pending_window_survives_new_mail_arrival(runtime):
    context = runtime
    context.asset.ingest_manner = "latest first"
    expected = expected_order(context)
    context.failed = expected[2]
    assert module.on_es_poll(OnESPollParams())
    context.rows["mail-7"] = {
        "id": "mail-7",
        "subject": "mail-7",
        "receivedDateTime": (
            datetime(2026, 11, 13, tzinfo=UTC) + timedelta(minutes=7)
        ).isoformat(),
    }
    context.failed = None
    context.sent.clear()
    assert module.on_es_poll(OnESPollParams())
    assert context.sent == ["mail-7"]
    context.sent.clear()
    assert module.on_es_poll(OnESPollParams())
    assert context.sent == []


def test_manual_poll_preserves_scheduled_checkpoint(runtime):
    state = runtime.asset.ingest_state
    original = {
        "es_last_time": "2026-11-12T00:00:00+00:00",
        "es_boundary_ids": ["previous"],
    }
    state.put_all(original)
    assert module.on_es_poll(OnESPollParams(container_count=1))
    assert len(runtime.sent) == 1
    assert state.get_all() == original


def test_already_processed_pending_ids_do_not_block_new_mail(runtime):
    state = runtime.asset.ingest_state
    timestamp = runtime.rows["mail-1"]["receivedDateTime"]
    state.put_all(
        {
            "es_last_time": timestamp,
            "es_boundary_ids": ["mail-1"],
            "es_pending_email_ids": [{"id": "mail-1", "created": timestamp}],
        }
    )
    assert module.on_es_poll(OnESPollParams())
    assert runtime.sent == []
    assert "es_pending_email_ids" not in state
    assert module.on_es_poll(OnESPollParams())
    assert runtime.sent == [f"mail-{i}" for i in range(2, 7)]


@pytest.mark.parametrize("manner", ["oldest first", "latest first"])
@pytest.mark.parametrize("bad_number", [1, 3, 6])
@pytest.mark.parametrize("kind", ["fetch", "build"])
def test_individual_message_failure_advances_persisted_checkpoint(
    runtime, mocker, manner, bad_number, kind, capsys
):
    context = runtime
    context.asset.ingest_manner = manner
    bad_id = f"mail-{bad_number}"
    private_error = "private-message-body-never-log"
    name = "_get_email_mime_content" if kind == "fetch" else "_build_finding_from_email"
    original = getattr(module, name)

    def process(*args, **kwargs):
        identifier = args[1] if kind == "fetch" else args[0]
        if identifier == bad_id:
            raise ValueError(private_error)
        return original(*args, **kwargs)

    mocker.patch.object(module, name, side_effect=process)
    expected = [
        identifier for identifier in expected_order(context) if identifier != bad_id
    ]
    assert module.on_es_poll(OnESPollParams())
    assert sorted(context.sent) == sorted(expected)
    logs = capsys.readouterr().out
    assert "Skipping" in logs
    assert private_error not in logs
    context.asset._ingest_state = AssetState(
        module.app.actions_manager, "ingest", "1", encrypted=False
    )
    context.sent.clear()
    assert module.on_es_poll(OnESPollParams())
    assert context.sent == []


def test_all_finding_build_failures_are_checkpointed(runtime, mocker):
    context = runtime
    mocker.patch.object(
        module,
        "_build_finding_from_email",
        side_effect=ValueError("Synthetic validation failure"),
    )
    assert module.on_es_poll(OnESPollParams())
    assert context.sent == []
    assert context.asset.ingest_state.get("es_last_time")
    assert module.on_es_poll(OnESPollParams())
    assert context.sent == []


def test_mailbox_listing_failure_does_not_advance_checkpoint(runtime):
    module.EWSHelper.return_value.make_rest_call.side_effect = RuntimeError(
        "Synthetic listing failure"
    )
    before = runtime.asset.ingest_state.get_all()
    assert not module.on_es_poll(OnESPollParams())
    assert runtime.asset.ingest_state.get_all() == before


@pytest.mark.parametrize(
    "status, reason",
    [(401, "authentication"), (403, "authentication"), (404, "mailbox")],
)
def test_initial_setup_failure_reports_safe_reason(runtime, status, reason):
    error = RuntimeError("private-password private-mailbox private-response")
    error.status_code = status
    module.EWSHelper.return_value.get_folder_id.side_effect = error
    assert not module.on_es_poll(OnESPollParams())
    output = module.app.actions_manager.add_result.call_args.args[0]
    summary = output.get_summary()
    assert summary["polling_failed"] is True
    assert summary["created"] == summary["failed"] == 0
    assert "private-password" not in repr(vars(output))
    assert summary["polling_errors"][0]["reason"] == reason
    assert f"reason={reason}" in output.get_message()


def test_missing_configured_folder_is_a_safe_mailbox_failure(runtime):
    runtime.asset.poll_folder = "private-missing-folder"
    module.EWSHelper.return_value.get_folder_id.return_value = None
    assert not module.on_es_poll(OnESPollParams())
    output = module.app.actions_manager.add_result.call_args.args[0]
    summary = output.get_summary()
    assert summary["polling_failed"] is True
    assert summary["created"] == summary["failed"] == 0
    assert not runtime.sent
    assert "private-missing" not in repr(vars(output))
    assert summary["polling_errors"][0]["reason"] == "mailbox"
