"""API keys (masked) + scoring weights form -- a modal dialog, NOT a routed
page, so it doesn't add a third route beyond Upload/Report.

Includes:
  - VirusTotal API key + connection test button
  - AbuseIPDB API key + connection test button
  - Shodan API key + connection test button
  - urlscan.io API key + connection test button
  - Sandbox provider + API key + connection test button
  - Full scoring weights including new Phase 1-4 signals
  - Suspicious URL keywords / TLDs / shorteners / urgency phrases
"""

from __future__ import annotations

from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from frontend.services.tokens import Light

_WEIGHT_LABELS = {
    # ── Original signals ──────────────────────────────────────────────────
    "brand_mismatch":                  "Brand mismatch (display name)",
    "brand_domain_lookalike":          "Lookalike/typosquat sender domain",
    "brand_domain_lookalike_threshold":"Lookalike similarity threshold (%)",
    "spf_fail":                        "SPF failure",
    "dkim_fail":                       "DKIM failure",
    "dmarc_fail":                      "DMARC failure",
    "header_issue":                    "Header issue (each)",
    "url_bad_keyword":                 "Suspicious URL keyword",
    "url_ip_host":                     "URL uses raw IP host",
    "url_shortener":                   "URL uses a link shortener",
    "suspicious_tld":                  "Suspicious top-level domain",
    "punycode_domain":                 "Punycode / IDN homograph domain",
    "attachment_executable":           "Dangerous attachment extension",
    "attachment_double_extension":     "Attachment double extension",
    "body_urgency_keyword":            "Urgency/pressure language in body",
    "vt_malicious_threshold":          "VirusTotal malicious engine threshold",
    "vt_malicious_points":             "VirusTotal malicious points",
    "abuseipdb_high_score":            "AbuseIPDB high-score threshold",
    "abuseipdb_points":                "AbuseIPDB high-score points",
    # ── Phase 1: social engineering signals ──────────────────────────────
    "lure_category":                   "Lure category detected (per category)",
    "anchor_mismatch":                 "Anchor text / href mismatch",
    # ── Phase 2–4 new signals ─────────────────────────────────────────────
    "redirect_suspicious":             "Suspicious redirect chain in URL",
    "macro_enabled":                   "Macro-enabled Office attachment",
    "embedded_executable":             "Embedded executable in attachment",
    "mime_magic_mismatch":             "MIME magic-byte mismatch in attachment",
    "vt_hash_malicious_points":        "VirusTotal attachment hash — malicious",
}

_SANDBOX_PROVIDERS = ["", "anyrun", "hybrid_analysis"]

# Status label text and color for each test state.
# Uses tokens.py colors — no raw hex outside this table.
_TEST_STATE: dict[str, tuple[str, str]] = {
    "idle":    ("",                                    Light.text_muted),
    "testing": ("Testing...",                          Light.text_muted),
    "ok":      ("Connected",                           Light.stage_done_text),
    "failed":  ("Failed",                              Light.stage_failed_text),
}


class SettingsDialog(QDialog):
    def __init__(self, settings: dict, parent=None) -> None:
        super().__init__(parent)
        self._api_client = None     # injected by SettingsController before show
        self.setWindowTitle("Settings")
        self.setMinimumWidth(600)
        self.setMinimumHeight(680)

        outer_layout = QVBoxLayout(self)

        content = QWidget()
        layout = QVBoxLayout(content)

        # ── API Keys group ────────────────────────────────────────────────
        keys_group = QGroupBox("API Keys")
        keys_form = QFormLayout(keys_group)

        # VirusTotal
        vt_configured = settings.get("virustotal_key_configured", False)
        self.vt_key_edit = _make_key_edit(vt_configured)
        self._vt_test_btn, self._vt_test_label, self._vt_msg_edit = \
            _make_test_widgets()
        self._vt_test_btn.clicked.connect(lambda: self._run_test("virustotal", self._vt_test_btn, self._vt_test_label, self._vt_msg_edit))
        vt_row = _make_key_row(vt_configured, self.vt_key_edit, self._vt_test_btn, self._vt_test_label, self._vt_msg_edit,
                               configured_hint="leave blank to keep, or type a new key to replace")

        # AbuseIPDB
        abuse_configured = settings.get("abuseipdb_key_configured", False)
        self.abuse_key_edit = _make_key_edit(abuse_configured)
        self._abuse_test_btn, self._abuse_test_label, self._abuse_msg_edit = \
            _make_test_widgets()
        self._abuse_test_btn.clicked.connect(lambda: self._run_test("abuseipdb", self._abuse_test_btn, self._abuse_test_label, self._abuse_msg_edit))
        abuse_row = _make_key_row(abuse_configured, self.abuse_key_edit, self._abuse_test_btn, self._abuse_test_label, self._abuse_msg_edit,
                                  configured_hint="leave blank to keep, or type a new key to replace")

        # Shodan (Phase 2)
        shodan_configured = settings.get("shodan_key_configured", False)
        self.shodan_key_edit = _make_key_edit(shodan_configured, placeholder_unconfigured="Optional — enables deep Shodan host lookups")
        self._shodan_test_btn, self._shodan_test_label, self._shodan_msg_edit = \
            _make_test_widgets()
        self._shodan_test_btn.clicked.connect(lambda: self._run_test("shodan", self._shodan_test_btn, self._shodan_test_label, self._shodan_msg_edit))
        shodan_row = _make_key_row(shodan_configured, self.shodan_key_edit, self._shodan_test_btn, self._shodan_test_label, self._shodan_msg_edit,
                                   configured_hint="leave blank to keep, or type a new key to replace",
                                   unconfigured_note="InternetDB free tier is always used")

        # urlscan.io
        urlscan_configured = settings.get("urlscan_key_configured", False)
        self.urlscan_key_edit = _make_key_edit(urlscan_configured, placeholder_unconfigured="Paste your urlscan.io API key here")
        self._urlscan_test_btn, self._urlscan_test_label, self._urlscan_msg_edit = \
            _make_test_widgets()
        self._urlscan_test_btn.clicked.connect(lambda: self._run_test("urlscan", self._urlscan_test_btn, self._urlscan_test_label, self._urlscan_msg_edit))
        urlscan_row = _make_key_row(urlscan_configured, self.urlscan_key_edit, self._urlscan_test_btn, self._urlscan_test_label, self._urlscan_msg_edit,
                                    configured_hint="leave blank to keep, or type a new key to replace")

        keys_form.addRow("VirusTotal API key", vt_row)
        keys_form.addRow("AbuseIPDB API key", abuse_row)
        keys_form.addRow("Shodan API key", shodan_row)
        keys_form.addRow("urlscan.io API key", urlscan_row)

        # ── Privacy group ─────────────────────────────────────────────────
        privacy_group = QGroupBox("Privacy")
        privacy_layout = QVBoxLayout(privacy_group)
        self.active_url_fetch_check = QCheckBox("Enable active URL fetching")
        self.active_url_fetch_check.setChecked(bool(settings.get("active_url_fetch", False)))
        privacy_warning = QLabel(
            "Contacts the sender's servers from your IP address and may reveal "
            "that the mailbox is monitored."
        )
        privacy_warning.setWordWrap(True)
        privacy_warning.setStyleSheet(f"color: {Light.stage_failed_text}; font-size: 11px;")
        privacy_layout.addWidget(self.active_url_fetch_check)
        privacy_layout.addWidget(privacy_warning)

        # ── Sandbox group (Phase 5) ───────────────────────────────────────
        sandbox_group = QGroupBox("Sandbox Detonation (Phase 5)")
        sandbox_form = QFormLayout(sandbox_group)

        sandbox_configured = settings.get("sandbox_key_configured", False)
        current_provider = settings.get("sandbox_provider") or ""

        self.sandbox_provider_combo = QComboBox()
        for p in _SANDBOX_PROVIDERS:
            label = {"": "— disabled —", "anyrun": "Any.run", "hybrid_analysis": "Hybrid Analysis"}.get(p, p)
            self.sandbox_provider_combo.addItem(label, p)
        idx = self.sandbox_provider_combo.findData(current_provider)
        if idx >= 0:
            self.sandbox_provider_combo.setCurrentIndex(idx)

        self.sandbox_key_edit = _make_key_edit(sandbox_configured, placeholder_unconfigured="Paste sandbox API key here")
        self._sandbox_test_btn, self._sandbox_test_label, self._sandbox_msg_edit = \
            _make_test_widgets()
        self._sandbox_test_btn.clicked.connect(self._run_sandbox_test)
        sandbox_key_row = _make_key_row(sandbox_configured, self.sandbox_key_edit, self._sandbox_test_btn, self._sandbox_test_label, self._sandbox_msg_edit,
                                        configured_hint="leave blank to keep, or type a new key to replace",
                                        unconfigured_note="required for detonation")

        sandbox_form.addRow("Provider", self.sandbox_provider_combo)
        sandbox_form.addRow("API key", sandbox_key_row)

        # ── Scoring weights group ─────────────────────────────────────────
        scoring_group = QGroupBox("Scoring weights")
        scoring_form = QFormLayout(scoring_group)
        self._weight_spins: dict[str, QSpinBox] = {}
        scoring = settings.get("scoring", {})
        for key, label in _WEIGHT_LABELS.items():
            spin = QSpinBox()
            spin.setRange(0, 100)
            spin.setValue(int(scoring.get(key, 0)))
            self._weight_spins[key] = spin
            scoring_form.addRow(label, spin)

        # ── List groups ───────────────────────────────────────────────────
        keywords_group = QGroupBox("Suspicious URL keywords (comma-separated)")
        keywords_layout = QVBoxLayout(keywords_group)
        self.keywords_edit = QLineEdit(", ".join(settings.get("url_suspicious_keywords", [])))
        keywords_layout.addWidget(self.keywords_edit)

        tlds_group = QGroupBox("Suspicious TLDs (comma-separated, include the dot)")
        tlds_layout = QVBoxLayout(tlds_group)
        self.tlds_edit = QLineEdit(", ".join(settings.get("suspicious_tlds", [])))
        tlds_layout.addWidget(self.tlds_edit)

        shorteners_group = QGroupBox("URL shortener domains (comma-separated)")
        shorteners_layout = QVBoxLayout(shorteners_group)
        self.shorteners_edit = QLineEdit(", ".join(settings.get("url_shorteners", [])))
        shorteners_layout.addWidget(self.shorteners_edit)

        urgency_group = QGroupBox("Urgency/pressure phrases (comma-separated)")
        urgency_layout = QVBoxLayout(urgency_group)
        self.urgency_edit = QLineEdit(", ".join(settings.get("urgency_keywords", [])))
        urgency_layout.addWidget(self.urgency_edit)

        brands_group = QGroupBox("Brand domains (read-only)")
        brands_layout = QVBoxLayout(brands_group)
        brands_text = QTextEdit()
        brands_text.setReadOnly(True)
        lines = [
            f"{brand}: {', '.join(domains)}"
            for brand, domains in settings.get("brand_domains", {}).items()
        ]
        brands_text.setPlainText("\n".join(lines))
        brands_text.setMaximumHeight(100)
        brands_layout.addWidget(brands_text)

        layout.addWidget(keys_group)
        layout.addWidget(privacy_group)
        layout.addWidget(sandbox_group)
        layout.addWidget(scoring_group)
        layout.addWidget(keywords_group)
        layout.addWidget(tlds_group)
        layout.addWidget(shorteners_group)
        layout.addWidget(urgency_group)
        layout.addWidget(brands_group)
        layout.addStretch(1)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setWidget(content)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)

        outer_layout.addWidget(scroll)
        outer_layout.addWidget(buttons)

    # ── Provider test dispatch ────────────────────────────────────────────────

    def _run_test(
        self,
        provider: str,
        btn: QPushButton,
        status_lbl: QLabel,
        msg_edit: QPlainTextEdit,
    ) -> None:
        """Fire the connection test off the UI thread via the controller's
        run_async helper.  The controller reference is injected as
        ``self._controller`` before exec() is called."""
        if self._api_client is None:
            return
        btn.setEnabled(False)
        _set_test_state(status_lbl, "testing")
        msg_edit.setPlainText("")

        from frontend.services.async_worker import run_async

        def _on_result(result: dict) -> None:
            state = "ok" if result.get("ok") else "failed"
            _set_test_state(status_lbl, state)
            msg_edit.setPlainText(result.get("message", ""))
            btn.setEnabled(True)

        def _on_error(err: object) -> None:
            _set_test_state(status_lbl, "failed")
            msg_edit.setPlainText(str(err))
            btn.setEnabled(True)

        run_async(
            self._api_client.test_provider,
            provider,
            on_success=_on_result,
            on_error=_on_error,
        )

    def _run_sandbox_test(self) -> None:
        """Test whichever sandbox provider is currently selected in the combo."""
        provider = self.sandbox_provider_combo.currentData() or ""
        if provider not in ("anyrun", "hybrid_analysis"):
            self._sandbox_msg_edit.setPlainText("Select a provider first.")
            return
        self._run_test(provider, self._sandbox_test_btn, self._sandbox_test_label, self._sandbox_msg_edit)

    # ── Payload helpers ───────────────────────────────────────────────────────

    @staticmethod
    def _parse_csv(text: str) -> list[str]:
        return [item.strip() for item in text.split(",") if item.strip()]

    def scoring_payload(self) -> dict:
        return {key: spin.value() for key, spin in self._weight_spins.items()}

    def keywords_payload(self) -> list[str]:
        return self._parse_csv(self.keywords_edit.text())

    def tlds_payload(self) -> list[str]:
        return self._parse_csv(self.tlds_edit.text())

    def shorteners_payload(self) -> list[str]:
        return self._parse_csv(self.shorteners_edit.text())

    def urgency_payload(self) -> list[str]:
        return self._parse_csv(self.urgency_edit.text())

    def keys_payload(self) -> dict:
        """Returns only the fields the user actually filled in.

        Leaving a field blank means 'leave unchanged'.
        Omitting the field from the returned dict = 'no change'.
        """
        payload: dict[str, str] = {}
        if self.vt_key_edit.text():
            payload["virustotal_key"] = self.vt_key_edit.text()
        if self.abuse_key_edit.text():
            payload["abuseipdb_key"] = self.abuse_key_edit.text()
        if self.shodan_key_edit.text():
            payload["shodan_key"] = self.shodan_key_edit.text()
        if self.urlscan_key_edit.text():
            payload["urlscan_key"] = self.urlscan_key_edit.text()
        return payload

    def sandbox_payload(self) -> dict:
        """Returns sandbox provider and key if they have been touched.

        The provider combo always has a value so we always include it.
        The key is only included when the user typed something.
        """
        payload: dict = {}
        provider = self.sandbox_provider_combo.currentData() or ""
        payload["sandbox_provider"] = provider or None
        if self.sandbox_key_edit.text():
            payload["sandbox_api_key"] = self.sandbox_key_edit.text()
        return payload

    def active_url_fetch_payload(self) -> bool:
        """Returns the current state of the active URL fetch checkbox."""
        return self.active_url_fetch_check.isChecked()


# ── Widget factories ──────────────────────────────────────────────────────────

def _make_key_edit(
    configured: bool,
    *,
    placeholder_unconfigured: str = "Paste API key here",
) -> QLineEdit:
    edit = QLineEdit()
    edit.setEchoMode(QLineEdit.EchoMode.Password)
    edit.setPlaceholderText(
        "Leave blank to keep existing key" if configured else placeholder_unconfigured
    )
    return edit


def _make_test_widgets() -> tuple[QPushButton, QLabel, QPlainTextEdit]:
    """Return (test_button, status_label, message_edit)."""
    btn = QPushButton("Test")
    btn.setFixedWidth(60)
    btn.setToolTip("Check connectivity and API key validity")

    lbl = QLabel("")
    lbl.setFixedWidth(80)
    lbl.setStyleSheet(f"font-size: 11px; color: {Light.text_muted};")

    msg = QPlainTextEdit()
    msg.setReadOnly(True)
    msg.setMaximumHeight(40)
    msg.setPlaceholderText("Test result will appear here")
    msg.setStyleSheet(f"font-size: 11px; color: {Light.text_muted};")

    return btn, lbl, msg


def _make_key_row(
    configured: bool,
    key_edit: QLineEdit,
    test_btn: QPushButton,
    test_lbl: QLabel,
    msg_edit: QPlainTextEdit,
    *,
    configured_hint: str = "",
    unconfigured_note: str = "",
) -> QWidget:
    """Compose a full provider row: status note, [key field | Test | state], message box."""
    container = QWidget()
    vbox = QVBoxLayout(container)
    vbox.setContentsMargins(0, 0, 0, 0)
    vbox.setSpacing(3)

    # Configured / not-configured note
    if configured:
        note = QLabel(f"Configured — {configured_hint}" if configured_hint else "Configured")
        note.setStyleSheet(f"color: {Light.stage_done_text}; font-size: 11px;")
    else:
        note_text = "Not configured"
        if unconfigured_note:
            note_text += f" ({unconfigured_note})"
        note = QLabel(note_text)
        note.setStyleSheet(f"color: {Light.text_muted}; font-size: 11px;")
    vbox.addWidget(note)

    # Key field + Test button + test state label
    hbox = QHBoxLayout()
    hbox.setContentsMargins(0, 0, 0, 0)
    hbox.setSpacing(6)
    hbox.addWidget(key_edit, stretch=1)
    hbox.addWidget(test_btn)
    hbox.addWidget(test_lbl)
    vbox.addLayout(hbox)

    # Message area (plain text, no emoji)
    vbox.addWidget(msg_edit)

    return container


def _set_test_state(lbl: QLabel, state: str) -> None:
    """Update a test status label for the given state: idle/testing/ok/failed."""
    text, color = _TEST_STATE.get(state, ("", Light.text_muted))
    lbl.setText(text)
    lbl.setStyleSheet(f"font-size: 11px; color: {color};")
