"""3.10.0 — key-algorithm notices.

P-256 and Ed25519 are shown as deprecated (NIST, *Cryptographic Algorithm
Transitions*, December 2026) wherever a key is chosen or approved, and the CA
form says that an ML-DSA key cannot be kept in the HSM. Notices only: nothing
is refused, and no API field changes."""
import json
import re
from datetime import date

import pytest

from app.models.ca import CertificateAuthority
from app.services import algorithm_status, ca_service, cert_service, crypto_utils, csr_service, pqc

PASS = "test-passphrase"
JSON = {"Accept": "application/json"}
FORMS = ("/ca/create", "/certificates/create", "/csr/create")
DEPRECATED = (("EC", 256, "P-256"), ("ED25519", 256, "Ed25519"))
NOT_DEPRECATED = (("EC", 384), ("EC", 521), ("RSA", 2048), ("RSA", 4096), ("ED448", 456),
                  ("ML-DSA-44", 10496), ("ML-DSA-65", 15616), ("ML-DSA-87", 20736), ("ML-KEM-768", 9472))


def _root(name, key_type, key_size):
    return ca_service.create_root_ca(name=name, subject_attrs={"CN": name}, key_type=key_type,
                                     key_size=key_size, validity_days=3650, passphrase=PASS)


def _note(page):
    """The page's deprecation warning element, or None."""
    m = re.search(r'<div[^>]*id="deprecated_note"[^>]*>.*?</div>', page, re.S)
    return m.group(0) if m else None


class TestStatusTable:
    @pytest.mark.parametrize("key_type, key_size, name", DEPRECATED)
    def test_the_two_deprecated_algorithms(self, key_type, key_size, name):
        assert algorithm_status.deprecated_name(key_type, key_size) == name
        assert algorithm_status.deprecated_name(key_type, str(key_size)) == name      # a form value
        notice = algorithm_status.notice(key_type, key_size)
        assert notice["name"] == name and notice["label"] == "Deprecated algorithm"
        assert notice["text"].startswith(f"{name} is deprecated.")
        assert notice["url"] == "https://csrc.nist.gov/projects/crypto-transitions"

    def test_ed25519_has_one_size_and_needs_none(self):
        assert algorithm_status.deprecated_name("ED25519") == "Ed25519"
        assert algorithm_status.deprecated_name("ED25519", None) == "Ed25519"

    @pytest.mark.parametrize("key_type, key_size", NOT_DEPRECATED)
    def test_everything_else_carries_no_notice(self, key_type, key_size):
        assert algorithm_status.deprecated_name(key_type, key_size) is None
        assert algorithm_status.notice(key_type, key_size) is None

    @pytest.mark.parametrize("key_type, key_size", [(None, None), ("", ""), ("EC", None), ("EC", "abc"),
                                                    ("EC", ""), ("DSA", 2048), ("ec", 256)])
    def test_unknown_input_is_simply_no_notice(self, key_type, key_size):
        assert algorithm_status.notice(key_type, key_size) is None

    def test_the_dates_are_the_ones_nist_published(self):
        """Pinned on purpose: NIST says it will update the page, and a change of
        date here has to be a decision, not a typo."""
        assert algorithm_status.DISALLOWED_AFTER == date(2027, 12, 31)
        for text in algorithm_status.form_table().values():
            assert "disallows them after 31 December 2027" in text
            assert "December 2026" in text and "smaller than 384 bits" in text
            assert "P-384 or P-521 (acceptable through 2028) or ML-DSA" in text
            assert "stays verifiable" in text

    def test_form_table_is_keyed_the_way_the_script_looks_it_up(self):
        table = algorithm_status.form_table()
        assert set(table) == {"EC:256", "ED25519"}
        assert table["EC:256"].startswith("P-256 is deprecated.")
        assert table["ED25519"].startswith("Ed25519 is deprecated.")

    def test_every_key_type_the_forms_offer_is_classified(self):
        """A key type added to the central lists is either deprecated or not —
        this fails loudly if `deprecated_name` cannot take it."""
        for key_type in crypto_utils.CERTIFICATE_KEY_TYPES:
            sizes = crypto_utils.EC_SIZES if key_type == "EC" else (None,)
            for size in sizes:
                algorithm_status.notice(key_type, size)
        assert algorithm_status.deprecated_name("EC", crypto_utils.EC_SIZES[0]) == "P-256"

    def test_hsm_notice_is_for_post_quantum_signature_keys_only(self):
        for key_type in pqc.SIGNATURE_TYPES:
            assert algorithm_status.hsm_notice(key_type) == "An ML-DSA key cannot be kept in the HSM"
        for key_type in ("RSA", "EC", "ED25519", "ED448", "ML-KEM-768", None, ""):
            assert algorithm_status.hsm_notice(key_type) is None
        assert "cannot be kept in the HSM" in algorithm_status.HSM_PQ_TEXT
        assert "P-256 and Ed25519 are deprecated" in algorithm_status.HSM_PQ_TEXT


class TestForms:
    @pytest.mark.parametrize("path", FORMS)
    def test_each_key_form_carries_the_hidden_warning_and_its_table(self, path, auth_admin, app, db):
        with app.app_context():
            _root("Notice Form Root", "RSA", 2048)
            page = auth_admin.get(path).get_data(as_text=True)
            note = _note(page)
            assert note is not None and " hidden>" in note and "alert-warning" in note
            assert 'id="deprecated_note_text"' in note
            assert ('href="https://csrc.nist.gov/projects/crypto-transitions" target="_blank" '
                    'rel="noopener noreferrer"') in note
            # the table the script reads is the service's, as JSON
            table = json.loads(re.search(r"var keyAlgorithmNotices = (\{.*?\});", page).group(1))
            assert table == algorithm_status.form_table()
            # the page's own handler refreshes the warning whenever it rebuilds the size list
            body = re.search(r"function updateKeySizes\(\) \{.*?\n\}", page, re.S).group(0)
            assert "updateKeyAlgorithmNote();" in body
            assert page.count('id="deprecated_note"') == 1

    def test_the_warning_script_uses_the_response_nonce(self, auth_admin, app, db):
        with app.app_context():
            r = auth_admin.get("/csr/create")
            page = r.get_data(as_text=True)
            nonce = re.search(r'<script nonce="([^"]+)">\s*// 3\.10\.0', page).group(1)
            assert f"'nonce-{nonce}'" in r.headers["Content-Security-Policy"]

    def test_ca_form_says_an_ml_dsa_key_cannot_live_in_the_hsm(self, auth_admin, app, db, monkeypatch):
        with app.app_context():
            from app.routes import ca as ca_routes
            monkeypatch.setattr(ca_routes, "hsm_available", lambda: True)
            page = auth_admin.get("/ca/create").get_data(as_text=True)
            warning = re.search(r'<div[^>]*id="pq_hsm_note"[^>]*>.*?</div>', page, re.S).group(0)
            assert " hidden>" in warning and "alert-warning" in warning
            assert "An ML-DSA key cannot be kept in the HSM." in warning
            assert "encrypted under the master passphrase" in warning
            # next to the selector whose HSM option the script greys out
            assert 'id="hsm_pq_hint" hidden>' in page and 'id="key_backend"' in page
            body = re.search(r"function updateKeySizes\(\) \{.*?\n\}", page, re.S).group(0)
            assert "pq_hsm_note" in body and "hsm_pq_hint" in body
            # the sentence is no longer buried at the end of the long ML-DSA note
            assert "The key stays on the software backend" not in page

    def test_ca_form_without_a_token_still_explains_it(self, auth_admin, app, db, monkeypatch):
        with app.app_context():
            from app.routes import ca as ca_routes
            monkeypatch.setattr(ca_routes, "hsm_available", lambda: False)
            page = auth_admin.get("/ca/create").get_data(as_text=True)
            assert 'id="pq_hsm_note"' in page and 'id="key_backend"' not in page and 'id="hsm_pq_hint"' not in page

    @pytest.mark.parametrize("path", ("/certificates/create", "/csr/create"))
    def test_leaf_forms_have_no_hsm_warning(self, path, auth_admin, app, db):
        with app.app_context():
            _root("Notice Leaf Root", "RSA", 2048)
            assert 'id="pq_hsm_note"' not in auth_admin.get(path).get_data(as_text=True)


class TestExistingKeys:
    def test_ca_detail_marks_a_deprecated_key(self, auth_admin, app, db):
        with app.app_context():
            p256 = _root("P256 Root", "EC", 256)
            p384 = _root("P384 Root", "EC", 384)
            page = auth_admin.get(f"/ca/{p256.id}").get_data(as_text=True)
            assert "EC 256 <span class=\"badge bg-warning text-dark\"" in page
            assert ">Deprecated algorithm</span>" in page and "P-256 is deprecated." in page
            assert "Deprecated algorithm" not in auth_admin.get(f"/ca/{p384.id}").get_data(as_text=True)

    def test_ca_detail_says_why_an_ml_dsa_key_is_a_software_key(self, auth_admin, app, db):
        with app.app_context():
            pq = _root("PQ Notice Root", "ML-DSA-65", 0)
            rsa = _root("RSA Notice Root", "RSA", 2048)
            page = auth_admin.get(f"/ca/{pq.id}").get_data(as_text=True)
            assert 'id="hsm_pq_reason"' in page and "An ML-DSA key cannot be kept in the HSM" in page
            assert "Deprecated algorithm" not in page
            assert 'id="hsm_pq_reason"' not in auth_admin.get(f"/ca/{rsa.id}").get_data(as_text=True)

    def test_certificate_detail_marks_a_deprecated_key(self, auth_admin, app, db):
        with app.app_context():
            root = _root("Leaf Notice Root", "RSA", 2048)
            ed = cert_service.create_certificate(root, {"CN": "ed.notice.example"}, [], 30, PASS, key_type="ED25519")
            p256 = cert_service.create_certificate(root, {"CN": "p256.notice.example"}, [], 30, PASS,
                                                   key_type="EC", key_size=256)
            rsa = cert_service.create_certificate(root, {"CN": "rsa.notice.example"}, [], 30, PASS)
            db.session.commit()
            page = auth_admin.get(f"/certificates/{ed.id}").get_data(as_text=True)
            assert ">Deprecated algorithm</span>" in page and "Ed25519 is deprecated." in page
            page = auth_admin.get(f"/certificates/{p256.id}").get_data(as_text=True)
            assert ">Deprecated algorithm</span>" in page and "P-256 is deprecated." in page
            assert "Deprecated algorithm" not in auth_admin.get(f"/certificates/{rsa.id}").get_data(as_text=True)

    def test_sign_page_warns_about_the_key_in_the_request(self, auth_admin, app, db):
        with app.app_context():
            _root("Sign Notice Root", "RSA", 2048)
            old, _key, _ = csr_service.create_csr({"CN": "p256.csr.example"}, [], "EC", 256, None)
            fine, _key, _ = csr_service.create_csr({"CN": "p384.csr.example"}, [], "EC", 384, None)
            ed, _key, _ = csr_service.create_csr({"CN": "ed.csr.example"}, [], "ED25519", 256, None)
            db.session.commit()
            note = _note(auth_admin.get(f"/csr/{old.id}/sign").get_data(as_text=True))
            assert note and " hidden" not in note.split(">")[0]
            assert "The key in this request: P-256 is deprecated." in note and "31 December 2027" in note
            note = _note(auth_admin.get(f"/csr/{ed.id}/sign").get_data(as_text=True))
            assert note and "The key in this request: Ed25519 is deprecated." in note
            assert _note(auth_admin.get(f"/csr/{fine.id}/sign").get_data(as_text=True)) is None

    def test_renew_page_warns_that_the_key_type_is_kept(self, auth_admin, app, db):
        with app.app_context():
            root = _root("Renew Notice Root", "RSA", 2048)
            old = cert_service.create_certificate(root, {"CN": "renew.notice.example"}, [], 30, PASS,
                                                  key_type="EC", key_size=256)
            fine = cert_service.create_certificate(root, {"CN": "renew.fine.example"}, [], 30, PASS,
                                                   key_type="EC", key_size=384)
            db.session.commit()
            note = _note(auth_admin.get(f"/certificates/{old.id}/renew").get_data(as_text=True))
            assert note and "A renewal keeps the key type, with or without a new key. P-256 is deprecated." in note
            assert _note(auth_admin.get(f"/certificates/{fine.id}/renew").get_data(as_text=True)) is None


class TestNothingIsRefused:
    """The notices inform. A deprecated key type is created, signed and renewed
    exactly as before, and the API says nothing new."""

    def test_a_p256_ca_and_an_ed25519_certificate_are_still_issued(self, auth_admin, app, db):
        with app.app_context():
            r = auth_admin.post("/ca/create", headers=JSON, data={
                "name": "Still Allowed P256", "cn": "Still Allowed P256", "ca_type": "root",
                "key_type": "EC", "key_size": "256", "validity_days": "3650"})
            assert r.status_code in (200, 201), r.get_data(as_text=True)
            ca = CertificateAuthority.query.filter_by(name="Still Allowed P256").one()
            assert (ca.key_type, ca.key_size) == ("EC", 256)
            r = auth_admin.post("/certificates/create", headers=JSON, data={
                "cn": "ed.still.example", "ca_id": str(ca.id), "key_type": "ED25519", "key_size": "256",
                "validity_days": "30"})
            assert r.status_code in (200, 201), r.get_data(as_text=True)
            body = r.get_json()
            assert "warning" not in json.dumps(body).lower() and "deprecat" not in json.dumps(body).lower()

    def test_serializers_are_unchanged(self, app, db):
        with app.app_context():
            ca = _root("Serializer P256", "EC", 256)
            keys = set(ca.to_dict(detail=True))
            assert not {k for k in keys if "deprecat" in k or "notice" in k or "status_text" in k}
