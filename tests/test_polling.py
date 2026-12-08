# Copyright (c) 2026 Splunk Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

from email.message import EmailMessage

import pytest
from lxml import etree
from soar_sdk.apis.vault import Vault
from soar_sdk.params import OnPollParams

from src import app as ews_app, ews_soap


def test_latest_first_only_descends_for_initial_window() -> None:
    assert ews_app._poll_order("latest first", None) == "Descending"
    assert ews_app._poll_order("latest first", "2026-07-18T00:00:00Z") == "Ascending"
    assert ews_app._poll_order("oldest first", None) == "Ascending"


def test_resume_restriction_includes_checkpoint_boundary() -> None:
    restriction = ews_soap.xml_get_restriction(
        "2026-07-18T00:00:00Z",
        inclusive=True,
    )

    assert b"IsGreaterThanOrEqualTo" in etree.tostring(restriction)


def test_mixed_item_types_are_restored_to_global_timestamp_order() -> None:
    grouped_items = [
        {"id": "new-message", "last_modified": "2026-07-18T03:00:00Z"},
        {"id": "old-message", "last_modified": "2026-07-18T01:00:00Z"},
        {"id": "middle-meeting", "last_modified": "2026-07-18T02:00:00Z"},
    ]

    ordered = ews_app._order_email_ids(grouped_items, "LastModifiedTime", "Ascending")

    assert [item["id"] for item in ordered] == [
        "old-message",
        "middle-meeting",
        "new-message",
    ]


def test_descending_initial_window_preserves_global_order() -> None:
    grouped_items = [
        {"id": "old-message", "created": "2026-07-18T01:00:00Z"},
        {"id": "new-meeting", "created": "2026-07-18T03:00:00Z"},
        {"id": "middle-message", "created": "2026-07-18T02:00:00Z"},
    ]

    ordered = ews_app._order_email_ids(grouped_items, "DateTimeCreated", "Descending")

    assert [item["id"] for item in ordered] == [
        "new-meeting",
        "middle-message",
        "old-message",
    ]


@pytest.mark.parametrize(
    "save_result",
    [(True, "Created", 42), (False, "Duplicate container found", 42)],
    ids=["new-container", "existing-container"],
)
def test_poll_now_saves_attachment_in_email_container(mocker, save_result) -> None:
    fixture_user = "poller@example.test"
    asset = ews_app.Asset(
        username=fixture_user, password=fixture_user, extract_attachments=True
    )
    mocker.patch.object(ews_app.app, "_asset", asset, create=True)
    mocker.patch.object(
        ews_app.Asset,
        "ingest_state",
        new_callable=mocker.PropertyMock,
        return_value=mocker.Mock(in_transaction=True),
    )
    actions = ews_app.app.actions_manager
    mocker.patch.object(actions, "save_container", return_value=save_result)
    save_artifacts = mocker.patch.object(actions, "save_artifacts", return_value=None)
    mocker.patch.object(actions, "add_result")

    helper = mocker.patch.object(ews_app, "EWSHelper").return_value
    helper.get_folder_id.return_value = "inbox"
    helper.make_rest_call.return_value = {
        "m:RootFolder": {"t:Items": {"t:Message": {"t:ItemId": {"@Id": "message-1"}}}}
    }
    mail = EmailMessage()
    mail.set_content("Test email body")
    content = b"test attachment"
    mail.add_attachment(
        content, maintype="application", subtype="octet-stream", filename="sample.bin"
    )
    mocker.patch.object(
        ews_app,
        "_get_email_mime_content",
        return_value=(mail.as_string(), {"subject": "Test email"}),
    )
    vault = mocker.Mock(spec=Vault)
    vault.create_attachment.return_value = "vault-1"

    assert ews_app.on_poll(
        OnPollParams(container_count=1), soar=mocker.Mock(vault=vault)
    )

    vault.create_attachment.assert_called_once_with(
        container_id=42, file_content=content, file_name="sample.bin"
    )
    saved_artifacts = save_artifacts.call_args.args[0]
    assert [artifact["name"] for artifact in saved_artifacts] == [
        "Email Artifact",
        "Vault Artifact",
    ]
    assert saved_artifacts[-1]["container_id"] == 42
    assert saved_artifacts[-1]["cef"]["vaultId"] == "vault-1"
