"""The two commands that take a secret from a file or from standard input
(`flask keys rotate-passphrase --new-file`, `flask users reset-password
--new-file`) read it through one helper, `cli._read_secret_input` (3.9.1)."""
import io
import sys
import warnings

from app import cli
from app.models.ca import CertificateAuthority
from app.services import ca_service, crypto_utils

OLD = "test-passphrase"          # TestConfig.MASTER_PASSPHRASE
NON_ASCII = "pässphrase-ñ-ключ-0123456789abcdef"


def _our_deprecations_are_errors():
    """A DeprecationWarning attributed to Chancery's own modules becomes an
    exception: the code under test must not call an API its libraries are
    about to remove. Warnings raised inside the libraries stay warnings."""
    warnings.filterwarnings("error", category=DeprecationWarning, module=r"app(\.|$)")


class TestHelper:
    def test_stdin_and_a_file_give_the_same_text_whatever_the_locale(self, tmp_path, monkeypatch):
        """Both are read as UTF-8, the way MASTER_PASSPHRASE_FILE is read at
        the next start. A stdin that the locale declares as Latin-1 used to be
        decoded as Latin-1 — a different passphrase than the same bytes in a
        file, and than the one the app would read afterwards."""
        data = (NON_ASCII + "\n").encode("utf-8")
        path = tmp_path / "new.txt"
        path.write_bytes(data)
        for declared in ("utf-8", "latin-1", "ascii"):
            monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(data), encoding=declared))
            assert cli._read_secret_input("-") == NON_ASCII + "\n", declared
        assert cli._read_secret_input(str(path)) == NON_ASCII + "\n"

    def test_standard_input_is_left_open(self, monkeypatch):
        stream = io.TextIOWrapper(io.BytesIO(b"first\n"), encoding="utf-8")
        monkeypatch.setattr(sys, "stdin", stream)
        assert cli._read_secret_input("-") == "first\n"
        assert not stream.closed

    def test_no_deprecated_click_api(self, monkeypatch):
        monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(b"x\n"), encoding="utf-8"))
        with warnings.catch_warnings():
            warnings.simplefilter("error", DeprecationWarning)
            assert cli._read_secret_input("-") == "x\n"


class TestCommands:
    def test_rotate_passphrase_from_stdin(self, app, db):
        with app.app_context():
            root = ca_service.create_root_ca(name="Stdin Root", subject_attrs={"CN": "Stdin Root"}, key_type="EC",
                                             key_size=256, validity_days=30, passphrase=OLD)
            db.session.commit()
            with warnings.catch_warnings():
                _our_deprecations_are_errors()
                r = app.test_cli_runner().invoke(args=["keys", "rotate-passphrase", "--new-file", "-", "--yes"],
                                                 input=(NON_ASCII + "\n").encode("utf-8"))
            assert r.exit_code == 0, (r.output, r.exception)
            db.session.expire_all()
            enc = db.session.get(CertificateAuthority, root.id).private_key_enc
            assert crypto_utils.decrypt_private_key(enc, NON_ASCII)

    def test_reset_password_from_stdin(self, app, admin_user):
        with warnings.catch_warnings():
            _our_deprecations_are_errors()
            r = app.test_cli_runner().invoke(args=["users", "reset-password", "testadmin", "--new-file", "-"],
                                             input="a-new-strong-password-ñ\n".encode("utf-8"))
        assert r.exit_code == 0, (r.output, r.exception)
        from app.models.user import User
        from app.extensions import db as _db
        _db.session.expire_all()
        assert _db.session.get(User, admin_user.id).check_password("a-new-strong-password-ñ")

    def test_a_missing_file_is_still_an_error(self, app, db, tmp_path):
        r = app.test_cli_runner().invoke(args=["keys", "rotate-passphrase", "--new-file",
                                               str(tmp_path / "absent.txt"), "--yes"])
        assert r.exit_code != 0
