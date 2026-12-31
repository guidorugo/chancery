import os
import sys

from flask import Flask, current_app, flash, g, jsonify, redirect, request, session, url_for

from .config import Config
from .extensions import db, login_manager, csrf


def create_app(config_class=Config):
    app = Flask(__name__)
    app.config.from_object(config_class)

    # G2: only trust X-Forwarded-* when explicitly told how many proxy hops sit
    # in front (TRUSTED_PROXY_COUNT). Default 0 = directly exposed, use
    # remote_addr as-is so a client cannot spoof its IP via a forged header.
    _hops = app.config.get("TRUSTED_PROXY_COUNT", 0)
    if _hops and _hops > 0:
        from werkzeug.middleware.proxy_fix import ProxyFix
        app.wsgi_app = ProxyFix(
            app.wsgi_app, x_for=_hops, x_proto=_hops, x_host=_hops, x_port=_hops
        )

    db.init_app(app)
    login_manager.init_app(app)
    # DoS-1: set up rate limiting BEFORE Basic Auth so the limiter's
    # before_request runs first — a flooding IP is rejected with 429 before the
    # expensive password-hash / audit write inside check_basic_auth.
    _setup_rate_limiting(app)
    _setup_basic_auth(app)
    csrf.init_app(app)

    _check_security(app)

    _check_signature_policy(app)
    _check_require_2fa(app)
    _check_acme_challenge_types(app)
    _check_api_docs(app)
    _validate_ldap_config(app)
    _validate_key_backend_config(app)
    _configure_session(app)
    _setup_security_headers(app)
    _setup_error_handlers(app)
    _register_template_context(app)
    _setup_password_change_guard(app)

    from .routes.auth import auth_bp
    from .routes.dashboard import dashboard_bp
    from .routes.ca import ca_bp
    from .routes.certificates import certificates_bp
    from .routes.csr import csr_bp
    from .routes.public import public_bp
    from .routes.users import users_bp
    from .routes.health import health_bp
    from .routes.metrics import metrics_bp
    from .routes.acme import acme_bp
    from .routes.apidocs import apidocs_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(ca_bp)
    app.register_blueprint(certificates_bp)
    app.register_blueprint(csr_bp)
    app.register_blueprint(public_bp)
    app.register_blueprint(users_bp)
    app.register_blueprint(health_bp)
    app.register_blueprint(metrics_bp)
    app.register_blueprint(acme_bp)
    # F22 (3.8.0): OpenAPI document + Swagger UI. Deliberately NOT exempted from
    # the limiter, the password-change/2FA gate or the token scope check.
    app.register_blueprint(apidocs_bp)

    # Monitoring probes must not be throttled if rate limiting is enabled.
    if getattr(app, "limiter", None) is not None:
        app.limiter.exempt(health_bp)
        app.limiter.exempt(metrics_bp)
        # G8-4: CRL/OCSP clients poll far more often than humans use the UI —
        # the public blueprint gets its own, larger bucket.
        app.limiter.limit(app.config.get("PUBLIC_RATE_LIMIT", "600/minute"))(public_bp)
        app.limiter.limit(app.config.get("ACME_RATE_LIMIT", "300/minute"))(acme_bp)

    from .cli import (keys_cli, certs_cli, users_cli, crl_cli, metrics_cli, profiles_cli,
                      scheduler_cli, ocsp_cli, api_token_cli, acme_cli, audit_cli)
    app.cli.add_command(keys_cli)
    app.cli.add_command(certs_cli)
    app.cli.add_command(users_cli)
    app.cli.add_command(crl_cli)
    app.cli.add_command(metrics_cli)
    app.cli.add_command(profiles_cli)
    app.cli.add_command(scheduler_cli)
    app.cli.add_command(ocsp_cli)
    app.cli.add_command(api_token_cli)
    app.cli.add_command(acme_cli)
    app.cli.add_command(audit_cli)

    with app.app_context():
        from . import models  # noqa: F401
        db.create_all()
        _migrate_schema()
        # F1: the built-in certificate profiles (idempotent; operator edits survive).
        from .services import profile_service
        profile_service.ensure_builtins()
        _create_default_admin(app)

    # F8: background scheduler — starts only in a real serving process
    # (CHANCERY_RUN_SCHEDULER=1 from the entrypoint, not TESTING, enabled).
    from .services import scheduler_service
    scheduler_service.start(app)

    return app


def _register_template_context(app):
    """Expose the app version to every template (rendered as footer small-print).

    Uses the APP_VERSION env override if set, else the baked-in __version__ so
    the footer reflects exactly which build is running.
    """
    from ._version import __version__
    from .services import update_service

    app_version = os.environ.get("APP_VERSION") or __version__

    @app.context_processor
    def inject_app_version():
        update_available, latest_version = update_service.check(app.config)
        return {
            "app_version": app_version,
            "update_available": update_available,
            "latest_version": latest_version,
            "update_repo": app.config.get("UPDATE_CHECK_REPO") or "guidorugo/chancery",
        }

    # 3.10.0 key-algorithm notices. Jinja GLOBALS, not a context processor: the
    # `_macros.html` macros that use them are imported without context.
    from .services import algorithm_status, keybackend
    app.jinja_env.globals.update(
        key_algorithm_notice=algorithm_status.notice,
        key_algorithm_notices=algorithm_status.form_table,
        key_algorithm_source_url=algorithm_status.SOURCE_URL,
        key_hsm_notice=algorithm_status.hsm_notice,
        key_hsm_pq_text=algorithm_status.HSM_PQ_TEXT,
        # Experimental branch (ML-DSA in the token): what this server's HSM can hold.
        key_hsm_pq_capable_text=algorithm_status.HSM_PQ_CAPABLE_TEXT,
        hsm_holds=keybackend.hsm_holds,
    )

    @app.context_processor
    def inject_dual_control():
        # Injected as a CALLABLE — templates say dual_control_active() — so
        # pages that never reference it pay no user-count query.
        from .services import dual_control_service
        return {"dual_control_active": dual_control_service.is_active}


def _setup_password_change_guard(app):
    """Force a session user flagged ``must_change_password`` to set a new one
    before using the app (the bootstrap admin). Programmatic Basic Auth clients
    are exempt (they cannot do an interactive change); public endpoints and the
    change-password / logout routes stay reachable."""
    from flask import flash, redirect, url_for
    from flask_login import current_user

    _ALLOWED = {"auth.change_password", "auth.logout", "static",
                "auth.two_factor_setup", "auth.two_factor_disable", "auth.two_factor_recovery_codes"}

    @app.before_request
    def _require_password_change():
        if getattr(g, "basic_auth_used", False):
            return
        if request.blueprint in ("public", "health", "metrics", "acme") or request.endpoint in _ALLOWED:
            return
        if not current_user.is_authenticated:
            return
        if getattr(current_user, "must_change_password", False):
            flash("Please set a new password before continuing.", "warning")
            return redirect(url_for("auth.change_password"))
        # F13 / 2.28.0: REQUIRE_2FA (admins|all) forces enrolment through the
        # same gate — after the password change, so the bootstrap admin's first
        # login goes: seed password -> new password -> enrol -> app.
        from .services import totp_service
        if totp_service.enforced_for(current_user, app.config) and not getattr(current_user, "totp_enabled", False):
            flash("A second factor is required for your account. Enrol an authenticator to continue.", "warning")
            return redirect(url_for("auth.two_factor_setup"))


def _setup_basic_auth(app):
    """Configure HTTP Basic Auth via before_request + unauthorized_handler."""

    from .services.auth_service import CredentialCache
    app.basic_auth_cache = CredentialCache(app.config.get("BASIC_AUTH_CACHE_TTL_SECONDS", 60))

    @app.before_request
    def check_basic_auth():
        g.basic_auth_used = False
        g.basic_auth_user = None
        # g can outlive a single request when an app context is held open
        # around requests (tests do this); never let a previous request's
        # cached Flask-Login user leak into this one.
        g.pop("_login_user", None)

        g.api_token = None
        header = request.headers.get("Authorization", "")
        if header.startswith("Bearer "):
            return _check_api_token(header[len("Bearer "):].strip())

        if not app.config.get("BASIC_AUTH_ENABLED", True):
            return

        auth = request.authorization
        if auth is None or auth.type != "basic":
            return

        from .services import auth_service
        from .services.audit_service import log_action, sanitize_username_for_log

        result = auth_service.authenticate_basic(auth.username, auth.password)

        if not result.ok:
            log_action(
                "basic_auth_failed",
                target_type="user",
                details={
                    "username": sanitize_username_for_log(auth.username),
                    "auth_method": "basic_auth",
                    "reason": result.reason,
                },
            )
            db.session.commit()
            if result.reason == auth_service.REASON_LDAP_UNREACHABLE:
                response = jsonify({"error": "Directory service unavailable."})
                response.status_code = 503
                return response
            return

        g.basic_auth_used = True
        g.basic_auth_user = result.user
        # authenticate_basic() may have written audit entries (LDAP user
        # provisioning / role sync), and audit logging reads current_user —
        # which makes Flask-Login cache the anonymous user for the rest of
        # the request. Drop that cache so the request loader re-runs and
        # picks up g.basic_auth_user.
        g.pop("_login_user", None)

        log_action(
            "basic_auth_success",
            target_type="user",
            target_id=result.user.id,
            details={
                "username": result.user.username,
                "auth_method": "basic_auth",
                "auth_backend": result.auth_method,
            },
        )
        db.session.commit()

        # F13: an account protected by a second factor cannot be driven by its
        # bare password over Basic Auth — use a scoped API token (F12).
        if getattr(result.user, "totp_enabled", False):
            response = jsonify({"error": "This account uses two-factor authentication; Basic Auth is "
                                         "disabled for it. Create an API token (Preferences → API Tokens) instead."})
            response.status_code = 403
            return response

        # AUTH-3: a Basic-Auth user still flagged for a forced password change
        # must rotate it (via the web UI) before programmatic access is allowed,
        # so a never-rotated bootstrap seed can't be used indefinitely via the API.
        if getattr(result.user, "must_change_password", False):
            response = jsonify({
                "error": "Password change required — set a new password via the web UI "
                         "before using Basic Auth."
            })
            response.status_code = 403
            return response

        # 2.28.0: an account that REQUIRE_2FA obliges to enrol must not keep
        # working with the bare password over Basic Auth either — enrol in the
        # web UI, then use a scoped API token for scripts.
        from .services import totp_service
        if totp_service.enforced_for(result.user, app.config):
            response = jsonify({"error": "Two-factor authentication is required for this account (REQUIRE_2FA); "
                                         "enrol an authenticator in the web UI, then use an API token for scripts."})
            response.status_code = 403
            return response

    def _check_api_token(presented):
        """F12: `Authorization: Bearer chy_api_…` authenticates like Basic Auth
        (CSRF bypass, JSON errors, forced-password gate) but is additionally
        bound to the token's scopes. Metrics tokens (`cmt_`) are refused here,
        and API tokens are refused at /metrics — each kind opens one door."""
        from .models.api_token import TOKEN_PREFIX
        from .services import api_token_service
        from .services.audit_service import log_action

        if request.blueprint in ("metrics",):
            return  # /metrics does its own (metrics-token) check
        if not presented.startswith(TOKEN_PREFIX):
            kind = "metrics token" if presented.startswith("cmt_") else "unknown bearer token"
            log_action("api_token_auth_failed", target_type="api_token", details={"reason": kind})
            db.session.commit()
            return jsonify({"error": f"Not an API token ({kind}); use an Authorization: Bearer chy_api_… token."}), 401
        row = api_token_service.verify(presented)
        if row is None:
            token_id = presented[len(TOKEN_PREFIX):].partition("_")[0][:32]
            log_action("api_token_auth_failed", target_type="api_token",
                       details={"reason": "invalid, expired, revoked, or owner deactivated", "token_id": token_id})
            db.session.commit()
            return jsonify({"error": "Invalid or expired API token."}), 401
        g.basic_auth_used = True          # same programmatic-client semantics as Basic Auth
        g.basic_auth_user = row.user
        g.api_token = row
        g.pop("_login_user", None)
        api_token_service.touch(row)
        if getattr(row.user, "must_change_password", False):
            return jsonify({"error": "Password change required — set a new password via the web UI "
                                     "before using API tokens."}), 403
        scope = api_token_service.required_scope(request.method, request.endpoint)
        if scope is not None and not row.has_scope(scope):
            log_action("api_token_scope_denied", target_type="api_token", target_id=row.id,
                       details={"required": scope, "scopes": row.scopes, "endpoint": request.endpoint,
                                "method": request.method})
            db.session.commit()
            return jsonify({"error": f"This API token lacks the '{scope}' scope."}), 403

    @login_manager.unauthorized_handler
    def handle_unauthorized():
        # login_manager is a module-level singleton, so every create_app()
        # call re-registers this handler. Read config through current_app —
        # not the closed-over app — so the handler always serves the app
        # actually handling the request.
        if request.headers.get("Authorization", "").startswith("Bearer "):
            return jsonify({"error": "Invalid or expired API token."}), 401
        if current_app.config.get("BASIC_AUTH_ENABLED", True) and request.authorization is not None:
            realm = current_app.config.get("BASIC_AUTH_REALM", "chancery")
            response = jsonify({"error": "Invalid credentials."})
            response.status_code = 401
            response.headers["WWW-Authenticate"] = f'Basic realm="{realm}"'
            return response
        # API-4: a JSON client with no Basic-Auth header gets a clean 401 JSON
        # (no WWW-Authenticate, so no browser Basic dialog) rather than an HTML redirect.
        from .responses import wants_json
        if wants_json():
            return jsonify({"error": "Authentication required."}), 401
        return current_app.login_manager.login_view and _redirect_to_login() or ("Unauthorized", 401)

    def _redirect_to_login():
        from flask import flash, redirect, url_for
        flash("Please log in to access this page.", "warning")
        # G6-3: pass a path-only target — `_is_safe_url` (rightly) rejects the
        # absolute URL that was passed before, so `next` was never honoured.
        target = request.full_path if request.query_string else request.path
        return redirect(url_for(login_manager.login_view, next=target))


# G16-1: scripts/init-secrets.sh generates a 64-char SECRET_KEY and a 32-char
# MASTER_PASSPHRASE. Values well below that are warned about at startup (never
# refused — nothing may stop booting over this).
MIN_RECOMMENDED_SECRET_KEY_LEN = 32
MIN_RECOMMENDED_PASSPHRASE_LEN = 20


def _check_require_2fa(app):
    """2.28.0: refuse to start with an unknown REQUIRE_2FA — a typo must not
    silently leave enforcement off."""
    from .services import totp_service
    mode = (app.config.get("REQUIRE_2FA") or "off").lower()
    if mode not in totp_service.ENFORCEMENT_MODES:
        print(f"FATAL: REQUIRE_2FA={mode!r} is not one of {', '.join(totp_service.ENFORCEMENT_MODES)}.")
        sys.exit(1)


def _check_acme_challenge_types(app):
    """3.6.0: refuse to start with an unknown ACME_CHALLENGE_TYPES — a typo
    must not silently offer no challenge (or the wrong one)."""
    from .services.acme.service import parse_challenge_types
    try:
        parse_challenge_types(app.config.get("ACME_CHALLENGE_TYPES") or "http-01,dns-01")
    except ValueError as exc:
        print(f"FATAL: {exc}")
        sys.exit(1)


def _check_api_docs(app):
    """F22 (3.8.0): refuse to start with an unknown API_DOCS_TRY_IT_OUT — a typo
    must not silently leave "Try it out" fully enabled."""
    from .routes.apidocs import TRY_IT_OUT_MODES, try_it_out_mode
    mode = try_it_out_mode(app.config)
    if mode not in TRY_IT_OUT_MODES:
        print(f"FATAL: API_DOCS_TRY_IT_OUT={mode!r} is not one of {', '.join(TRY_IT_OUT_MODES)}.")
        sys.exit(1)


def _check_signature_policy(app):
    """F6: refuse to start with an unknown SIGNATURE_HASH_POLICY or
    RSA_SIGNATURE_HASH — a typo must not silently fall back to SHA-256 (or
    fail at the first signature)."""
    from .services import crypto_utils
    policy = app.config.get("SIGNATURE_HASH_POLICY", "legacy")
    if policy not in crypto_utils.SIGNATURE_HASH_POLICIES:
        print(f"FATAL: SIGNATURE_HASH_POLICY={policy!r} is not one of "
              f"{', '.join(crypto_utils.SIGNATURE_HASH_POLICIES)}.")
        sys.exit(1)
    rsa_hash = app.config.get("RSA_SIGNATURE_HASH", "sha256")
    if rsa_hash not in crypto_utils.HASH_ALGORITHMS:
        print(f"FATAL: RSA_SIGNATURE_HASH={rsa_hash!r} is not one of "
              f"{', '.join(crypto_utils.HASH_ALGORITHMS)}.")
        sys.exit(1)


def _check_security(app):
    """Reject insecure defaults in production; warn about weak-looking secrets."""
    if app.config.get("TESTING"):
        return
    if app.debug:
        # F2: debug mode exposes the Werkzeug interactive debugger (arbitrary
        # remote code execution) and skips the fatal insecure-default checks
        # below. Make that loud rather than silent — never enable debug in
        # production (the shipped gunicorn stack never does).
        print("WARNING: Flask debug mode is ON — the interactive debugger allows "
              "remote code execution and the insecure-default checks are skipped. "
              "Use only for local development.", file=sys.stderr)
        return

    insecure_secret = Config._INSECURE_SECRET_KEY
    insecure_passphrase = Config._INSECURE_PASSPHRASE

    # CORE-2: reject empty/blank as well as the literal insecure default — an
    # empty secret file (e.g. truncated on disk) must not boot silently. An
    # empty MASTER_PASSPHRASE would encrypt every CA key under an empty KDF input.
    secret = app.config.get("SECRET_KEY")
    if not secret or not secret.strip() or secret == insecure_secret:
        print("FATAL: SECRET_KEY is unset, blank, or the insecure default. "
              "Set a strong SECRET_KEY.", file=sys.stderr)
        sys.exit(1)

    passphrase = app.config.get("MASTER_PASSPHRASE")
    if not passphrase or not passphrase.strip() or passphrase == insecure_passphrase:
        print("FATAL: MASTER_PASSPHRASE is unset, blank, or the insecure default. "
              "Set a strong MASTER_PASSPHRASE.", file=sys.stderr)
        sys.exit(1)

    # G16-1: no strength check existed beyond the two literal defaults, so a
    # deployment that predates the secret generator (or typed its own values)
    # ran unnoticed. Warn only.
    if len(secret) < MIN_RECOMMENDED_SECRET_KEY_LEN:
        print(f"WARNING: SECRET_KEY is only {len(secret)} characters "
              "(scripts/init-secrets.sh generates 64). A guessable SECRET_KEY lets an "
              "attacker forge admin sessions — rotate it (active sessions drop once).",
              file=sys.stderr)
    if len(passphrase) < MIN_RECOMMENDED_PASSPHRASE_LEN:
        print(f"WARNING: MASTER_PASSPHRASE is only {len(passphrase)} characters "
              "(scripts/init-secrets.sh generates 32). Every software CA key and escrowed "
              "leaf key is wrapped under it; a short value is crackable offline from a "
              "stolen data/ directory.", file=sys.stderr)

    # NOTE: the ADMIN_PASSWORD insecure-default guard lives in
    # _create_default_admin — it only matters when the seed actually creates the
    # first admin. Once an admin exists, ADMIN_PASSWORD is unused and may be
    # removed from the environment / .env.


def _validate_ldap_config(app):
    """Fail fast on an unusable LDAP configuration (runs in every mode).

    This guards the environment-variable config only. Settings saved from the
    admin UI (ldap_settings row, which takes precedence at runtime) are
    validated by ldap_settings_service.validate() before they can be stored.
    """
    if not app.config.get("LDAP_ENABLED"):
        return

    def fatal(msg):
        print(f"FATAL: {msg}", file=sys.stderr)
        sys.exit(1)

    if not app.config.get("LDAP_SERVER_URI"):
        fatal("LDAP_ENABLED is true but LDAP_SERVER_URI is not set.")

    # E3: refuse silent plaintext LDAP. Every server URI must be ldaps:// or use
    # StartTLS, unless the operator explicitly opts into cleartext.
    if not app.config.get("LDAP_ALLOW_PLAINTEXT"):
        uris = [u.strip() for u in app.config["LDAP_SERVER_URI"].split(",") if u.strip()]
        plaintext = [u for u in uris
                     if u.lower().startswith("ldap://") and not app.config.get("LDAP_USE_STARTTLS")]
        if plaintext:
            fatal("LDAP over cleartext is refused: " + ", ".join(plaintext) +
                  ". Use ldaps:// or set LDAP_USE_STARTTLS=true; to override "
                  "(not recommended) set LDAP_ALLOW_PLAINTEXT=true.")

    template = app.config.get("LDAP_USER_DN_TEMPLATE")
    search_base = app.config.get("LDAP_USER_SEARCH_BASE")

    if template and search_base:
        fatal("Set either LDAP_USER_DN_TEMPLATE (direct bind) or "
              "LDAP_USER_SEARCH_BASE (search+bind), not both.")
    if not template and not search_base:
        fatal("LDAP_ENABLED is true but neither LDAP_USER_DN_TEMPLATE nor "
              "LDAP_USER_SEARCH_BASE is set.")
    if template and "{username}" not in template:
        fatal("LDAP_USER_DN_TEMPLATE must contain a {username} placeholder.")
    if search_base:
        if "{username}" not in app.config.get("LDAP_USER_FILTER", ""):
            fatal("LDAP_USER_FILTER must contain a {username} placeholder.")
        if not app.config.get("LDAP_BIND_DN") or not app.config.get("LDAP_BIND_PASSWORD"):
            fatal("Search+bind mode requires LDAP_BIND_DN and LDAP_BIND_PASSWORD "
                  "(anonymous directory search is not supported).")


def _validate_key_backend_config(app):
    """Fail fast when KEY_BACKEND=softhsm but the PKCS#11 token can't be used."""
    if app.config.get("KEY_BACKEND") != "softhsm":
        return

    def fatal(msg):
        print(f"FATAL: {msg}", file=sys.stderr)
        sys.exit(1)

    try:
        import pkcs11  # noqa: F401
    except Exception as exc:
        fatal(f"KEY_BACKEND=softhsm but python-pkcs11 is not importable: {exc}")

    module = app.config.get("PKCS11_MODULE")
    if not module or not os.path.exists(module):
        fatal(f"KEY_BACKEND=softhsm but PKCS11_MODULE does not exist: {module!r}")
    if not app.config.get("PKCS11_TOKEN_LABEL"):
        fatal("KEY_BACKEND=softhsm but PKCS11_TOKEN_LABEL is not set.")
    if not app.config.get("PKCS11_USER_PIN"):
        fatal("KEY_BACKEND=softhsm but PKCS11_USER_PIN (or PKCS11_USER_PIN_FILE) is not set.")


def _setup_security_headers(app):
    """Add security response headers to all responses."""
    import secrets

    @app.before_request
    def _set_csp_nonce():
        # TMPL-1: a per-request nonce authorises exactly the inline <script>
        # blocks our templates emit, so 'unsafe-inline' can be dropped from
        # script-src (inline event handlers were moved to addEventListener).
        g.csp_nonce = secrets.token_urlsafe(16)

    @app.context_processor
    def _inject_csp_nonce():
        return {"csp_nonce": g.get("csp_nonce", "")}

    @app.after_request
    def set_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        # E2/TMPL-1: restrict resource origins, frame embedding, and base URI.
        # script-src uses a per-request nonce (no 'unsafe-inline'); style-src
        # keeps 'unsafe-inline' for the handful of inline style="" attributes
        # (far lower risk than script). object/frame-ancestors are locked down.
        nonce = g.get("csp_nonce", "")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; "
            f"script-src 'self' https://cdn.jsdelivr.net 'nonce-{nonce}'; "
            "style-src 'self' https://cdn.jsdelivr.net 'unsafe-inline'; "
            "img-src 'self' data:; "
            "font-src 'self' https://cdn.jsdelivr.net; "
            "connect-src 'self'; "
            "object-src 'none'; base-uri 'self'; frame-ancestors 'none'; "
            "form-action 'self'",
        )
        # `same-origin` (not `no-referrer`): still never leaks the Referer to
        # third parties, but DOES send it on same-origin requests — so Flask-WTF's
        # HTTPS CSRF referer check works behind a TLS proxy. `no-referrer` made the
        # browser send no Referer at all, which that check rejects, 400'ing every
        # form POST (login included) over TLS.
        response.headers.setdefault("Referrer-Policy", "same-origin")
        # HSTS is ignored by browsers over plain HTTP, so it's safe to always
        # send; it takes effect once the app is served over TLS.
        response.headers.setdefault(
            "Strict-Transport-Security", "max-age=63072000; includeSubDomains"
        )
        return response


def _setup_error_handlers(app):
    """API-4/CORE-6: return JSON on common error statuses for API clients
    (Basic Auth / Accept: application/json), the default HTML otherwise."""
    from urllib.parse import urlsplit

    from flask_login import current_user
    from flask_wtf.csrf import CSRFError

    from .responses import wants_json

    @app.errorhandler(404)
    def _handle_404(e):
        if wants_json():
            return jsonify({"error": "Not found."}), 404
        return e.get_response()

    @app.errorhandler(405)
    def _handle_405(e):
        if wants_json():
            return jsonify({"error": "Method not allowed."}), 405
        return e.get_response()

    @app.errorhandler(500)
    def _handle_500(e):
        if wants_json():
            return jsonify({"error": "Internal server error."}), 500
        return "Internal Server Error", 500

    @app.errorhandler(CSRFError)
    def _handle_csrf_error(e):
        if wants_json():
            return jsonify({"error": e.description}), 400
        if not current_user.is_authenticated:
            # An idle session outlived PERMANENT_SESSION_LIFETIME, taking the
            # server-side CSRF token with it, so a form submitted from a stale
            # page (most visibly Logout) died on a raw 400. The user is
            # effectively logged out already — treat it as a session expiry.
            flash("Your session has expired. Please log in again.", "warning")
            return redirect(url_for("auth.login"))
        # Logged in but the submitted token is stale/invalid (e.g. a form
        # rendered before an app restart rotated SECRET_KEY): let the user
        # retry from a fresh page. Referrer is only honoured same-host —
        # Referrer-Policy: same-origin doesn't bind an attacker's own page.
        flash(
            "The form's security token was missing or expired — please try again.",
            "warning",
        )
        ref = request.referrer
        if ref:
            parts = urlsplit(ref)
            if not parts.netloc or parts.netloc == request.host:
                return redirect(ref)
        return redirect(url_for("dashboard.index"))


def _configure_session(app):
    """Set session cookie security flags."""

    @app.before_request
    def make_session_permanent():
        session.permanent = True


def _setup_rate_limiting(app):
    """Set up optional rate limiting if Flask-Limiter is installed and enabled."""
    if not app.config.get("RATE_LIMIT_ENABLED"):
        app.limiter = None
        return

    try:
        from flask_limiter import Limiter
        from flask_limiter.util import get_remote_address
        limiter = Limiter(
            app=app,
            key_func=get_remote_address,
            default_limits=[app.config.get("RATE_LIMIT_DEFAULT", "60/minute")],
            storage_uri="memory://",
        )
        app.limiter = limiter
    except ImportError:
        print("WARNING: RATE_LIMIT_ENABLED is true but Flask-Limiter is not installed. "
              "Install it with: pip install Flask-Limiter", file=sys.stderr)
        app.limiter = None


def _drop_ca_name_unique_constraint():
    """2.27.1: the original schema declared `certificate_authorities.name`
    UNIQUE at table level, which made a revoked CA's name unusable forever.
    SQLite cannot drop a table constraint, so while that constraint is still
    present the table is rebuilt from the current model with SQLite's
    documented create-copy-drop-rename procedure: every column, row and id is
    copied, and the referencing tables (certificates, CSRs, ca_certificates)
    keep pointing at `certificate_authorities` by name. Foreign-key
    enforcement is off on this connection (SQLAlchemy's SQLite default), so
    the drop cascades nothing; it is switched off explicitly otherwise. Runs
    once (the next start finds no such constraint) and only ever on SQLite.
    On failure the old table is left untouched and a warning is logged — the
    app keeps working, only name reuse stays refused (as a 409)."""
    import logging
    from sqlalchemy import text
    from sqlalchemy.schema import CreateTable
    from .models.ca import CertificateAuthority

    log = logging.getLogger(__name__)
    if db.engine.dialect.name != "sqlite":
        return
    table = "certificate_authorities"
    tmp = f"{table}__rebuild"
    legacy = None
    for row in db.session.execute(text(f"PRAGMA index_list({table})")).fetchall():
        # (seq, name, unique, origin, partial); origin 'u' = a UNIQUE table constraint
        if row[3] == "u" and row[2]:
            cols = [r[2] for r in db.session.execute(text(f"PRAGMA index_info({row[1]})")).fetchall()]
            if cols == ["name"]:
                legacy = row[1]
                break
    if legacy is None:
        return

    model_table = CertificateAuthority.__table__
    ddl = str(CreateTable(model_table).compile(db.engine)).strip()
    head = f"CREATE TABLE {table} ("
    if not ddl.startswith(head):
        log.error("Unexpected DDL for %s; leaving the legacy UNIQUE(name) in place", table)
        return
    ddl = ddl.replace(head, f"CREATE TABLE {tmp} (", 1)
    existing = [r[1] for r in db.session.execute(text(f"PRAGMA table_info({table})")).fetchall()]
    cols = [c.name for c in model_table.columns if c.name in existing]
    missing = [c for c in existing if c not in cols]
    if missing:
        log.error("%s has columns unknown to the model (%s); leaving the legacy UNIQUE(name) in place",
                  table, ", ".join(missing))
        return
    collist = ", ".join(cols)
    fk_on = bool(db.session.execute(text("PRAGMA foreign_keys")).scalar())
    log.warning("Rebuilding %s once to drop the legacy UNIQUE(name) constraint (%d columns)", table, len(cols))
    try:
        if fk_on:
            db.session.execute(text("PRAGMA foreign_keys=OFF"))
        db.session.execute(text(f"DROP TABLE IF EXISTS {tmp}"))
        db.session.execute(text(ddl))
        # From the INSERT on, everything is inside one transaction: the old
        # table is dropped only after the copy succeeded, or nothing changes.
        db.session.execute(text(f"INSERT INTO {tmp} ({collist}) SELECT {collist} FROM {table}"))
        db.session.execute(text(f"DROP TABLE {table}"))
        db.session.execute(text(f"ALTER TABLE {tmp} RENAME TO {table}"))
        db.session.commit()
    except Exception as exc:
        db.session.rollback()
        log.error("Could not rebuild %s (%s); the name of a revoked CA cannot be reused until this succeeds",
                  table, exc)
        try:
            db.session.execute(text(f"DROP TABLE IF EXISTS {tmp}"))
            db.session.commit()
        except Exception:
            db.session.rollback()
    finally:
        if fk_on:
            try:
                db.session.execute(text("PRAGMA foreign_keys=ON"))
                db.session.commit()
            except Exception:
                db.session.rollback()


def _migrate_schema():
    """Add new columns to existing SQLite tables (ALTER TABLE)."""
    from sqlalchemy import inspect, text
    inspector = inspect(db.engine)

    # Migrate users table
    if "users" in inspector.get_table_names():
        columns = {col["name"] for col in inspector.get_columns("users")}
        if "role" not in columns:
            # D2: default the new column to least-privilege so an upgrade from a
            # pre-role schema does not blanket-grant admin to every existing
            # user; then promote the configured ADMIN_USERNAME so an admin still
            # exists. (On a fresh DB the column exists already and this is skipped.)
            db.session.execute(text(
                "ALTER TABLE users ADD COLUMN role VARCHAR(20) NOT NULL DEFAULT 'csr_requester'"
            ))
            db.session.execute(
                text("UPDATE users SET role = 'admin' WHERE username = :u"),
                {"u": current_app.config.get("ADMIN_USERNAME", "admin")},
            )
        if "is_active_user" not in columns:
            db.session.execute(text(
                "ALTER TABLE users ADD COLUMN is_active_user BOOLEAN NOT NULL DEFAULT 1"
            ))
        if "auth_source" not in columns:
            db.session.execute(text(
                "ALTER TABLE users ADD COLUMN auth_source VARCHAR(10) NOT NULL DEFAULT 'local'"
            ))
        if "failed_login_count" not in columns:  # D1
            db.session.execute(text(
                "ALTER TABLE users ADD COLUMN failed_login_count INTEGER NOT NULL DEFAULT 0"
            ))
        if "locked_until" not in columns:
            db.session.execute(text(
                "ALTER TABLE users ADD COLUMN locked_until DATETIME"
            ))
        if "must_change_password" not in columns:
            db.session.execute(text(
                "ALTER TABLE users ADD COLUMN must_change_password BOOLEAN NOT NULL DEFAULT 0"
            ))
        for name, ddl in (  # F19: dual control for user management
            ("approval_status", "ALTER TABLE users ADD COLUMN approval_status VARCHAR(20) NOT NULL DEFAULT 'approved'"),
            ("created_by", "ALTER TABLE users ADD COLUMN created_by INTEGER REFERENCES users(id)"),
            ("approved_by", "ALTER TABLE users ADD COLUMN approved_by INTEGER REFERENCES users(id)"),
            ("approved_at", "ALTER TABLE users ADD COLUMN approved_at DATETIME"),
            ("pending_role", "ALTER TABLE users ADD COLUMN pending_role VARCHAR(20)"),
            ("pending_by", "ALTER TABLE users ADD COLUMN pending_by INTEGER REFERENCES users(id)"),
            ("password_reset_by", "ALTER TABLE users ADD COLUMN password_reset_by INTEGER REFERENCES users(id)"),
            ("password_reset_at", "ALTER TABLE users ADD COLUMN password_reset_at DATETIME"),
        ):
            if name not in columns:
                db.session.execute(text(ddl))
        # F13: TOTP second factor + session versioning (G6-4)
        for name, ddl in (
            ("totp_secret_enc", "ALTER TABLE users ADD COLUMN totp_secret_enc BLOB"),
            ("totp_enabled", "ALTER TABLE users ADD COLUMN totp_enabled BOOLEAN NOT NULL DEFAULT 0"),
            ("totp_confirmed_at", "ALTER TABLE users ADD COLUMN totp_confirmed_at DATETIME"),
            ("totp_last_step", "ALTER TABLE users ADD COLUMN totp_last_step INTEGER"),
            ("recovery_codes_json", "ALTER TABLE users ADD COLUMN recovery_codes_json TEXT"),
            ("session_version", "ALTER TABLE users ADD COLUMN session_version INTEGER NOT NULL DEFAULT 1"),
        ):
            if name not in columns:
                db.session.execute(text(ddl))

    # Migrate certificate_authorities table
    if "audit_logs" in inspector.get_table_names():  # F16: hash chain
        columns = {col["name"] for col in inspector.get_columns("audit_logs")}
        for name, ddl in (("prev_hash", "ALTER TABLE audit_logs ADD COLUMN prev_hash VARCHAR(64)"),
                          ("entry_hash", "ALTER TABLE audit_logs ADD COLUMN entry_hash VARCHAR(64)")):
            if name not in columns:
                db.session.execute(text(ddl))
        db.session.commit()

    if "certificate_authorities" in inspector.get_table_names():
        columns = {col["name"] for col in inspector.get_columns("certificate_authorities")}
        if "crl_pem" not in columns:
            db.session.execute(text(
                "ALTER TABLE certificate_authorities ADD COLUMN crl_pem TEXT"
            ))
        if "is_revoked" not in columns:
            db.session.execute(text(
                "ALTER TABLE certificate_authorities ADD COLUMN is_revoked BOOLEAN NOT NULL DEFAULT 0"
            ))
        if "revoked_at" not in columns:
            db.session.execute(text(
                "ALTER TABLE certificate_authorities ADD COLUMN revoked_at DATETIME"
            ))
        if "revocation_reason" not in columns:
            db.session.execute(text(
                "ALTER TABLE certificate_authorities ADD COLUMN revocation_reason VARCHAR(50)"
            ))
        # A1 key-backend columns (existing CAs are software-backed)
        if "key_backend" not in columns:
            db.session.execute(text(
                "ALTER TABLE certificate_authorities ADD COLUMN key_backend VARCHAR(20) NOT NULL DEFAULT 'software'"
            ))
        if "key_label" not in columns:
            db.session.execute(text(
                "ALTER TABLE certificate_authorities ADD COLUMN key_label VARCHAR(200)"
            ))
        # Dual-control columns (2.10.0); pre-existing CAs count as approved
        if "created_by" not in columns:
            db.session.execute(text(
                "ALTER TABLE certificate_authorities ADD COLUMN created_by INTEGER REFERENCES users(id)"
            ))
        if "approval_status" not in columns:
            db.session.execute(text(
                "ALTER TABLE certificate_authorities ADD COLUMN approval_status VARCHAR(20) NOT NULL DEFAULT 'approved'"
            ))
        if "approved_by" not in columns:
            db.session.execute(text(
                "ALTER TABLE certificate_authorities ADD COLUMN approved_by INTEGER REFERENCES users(id)"
            ))
        if "approved_at" not in columns:
            db.session.execute(text(
                "ALTER TABLE certificate_authorities ADD COLUMN approved_at DATETIME"
            ))
        # F1: per-CA profile allow-list (NULL = any profile).
        if "allowed_profiles_json" not in columns:
            db.session.execute(text(
                "ALTER TABLE certificate_authorities ADD COLUMN allowed_profiles_json TEXT"
            ))
        if "expiry_notified_at" not in columns:  # F10
            db.session.execute(text(
                "ALTER TABLE certificate_authorities ADD COLUMN expiry_notified_at DATETIME"
            ))
        if "name_constraints_json" not in columns:  # F2
            db.session.execute(text(
                "ALTER TABLE certificate_authorities ADD COLUMN name_constraints_json TEXT"
            ))
        if "certificate_policies_json" not in columns:  # F3
            db.session.execute(text(
                "ALTER TABLE certificate_authorities ADD COLUMN certificate_policies_json TEXT"
            ))
        if "ocsp_responder_cert_pem" not in columns:  # F7
            db.session.execute(text(
                "ALTER TABLE certificate_authorities ADD COLUMN ocsp_responder_cert_pem TEXT"
            ))
        if "ocsp_responder_key_enc" not in columns:  # F7
            db.session.execute(text(
                "ALTER TABLE certificate_authorities ADD COLUMN ocsp_responder_key_enc BLOB"
            ))
        for name, ddl in (  # F14
            ("acme_enabled", "ALTER TABLE certificate_authorities ADD COLUMN acme_enabled BOOLEAN NOT NULL DEFAULT 0"),
            ("acme_profile_id", "ALTER TABLE certificate_authorities ADD COLUMN acme_profile_id INTEGER REFERENCES certificate_profiles(id)"),
            ("acme_require_eab", "ALTER TABLE certificate_authorities ADD COLUMN acme_require_eab BOOLEAN NOT NULL DEFAULT 1"),
            ("acme_allow_wildcards", "ALTER TABLE certificate_authorities ADD COLUMN acme_allow_wildcards BOOLEAN NOT NULL DEFAULT 0"),  # 3.6.0
        ):
            if name not in columns:
                db.session.execute(text(ddl))
        # G9-1: DB-level uniqueness for CA serials (generated serials are random
        # and imports check in code; the index closes the race). Committed first
        # and guarded so a legacy DB with a duplicate keeps booting.
        db.session.commit()
        # 2.27.1: names are unique among non-revoked CAs only. The original
        # table-level UNIQUE(name) has to go (SQLite: table rebuild), then the
        # partial unique index takes over (fresh DBs get it from create_all).
        _drop_ca_name_unique_constraint()
        try:
            db.session.execute(text(
                "CREATE UNIQUE INDEX IF NOT EXISTS ux_certificate_authorities_name_active "
                "ON certificate_authorities (name) WHERE is_revoked IS NOT 1"
            ))
            db.session.commit()
        except Exception as exc:
            db.session.rollback()
            import logging
            logging.getLogger(__name__).warning(
                "Could not create the partial unique index on certificate_authorities.name: %s", exc)
        try:
            db.session.execute(text(
                "CREATE UNIQUE INDEX IF NOT EXISTS ux_certificate_authorities_serial "
                "ON certificate_authorities (serial_number)"
            ))
            db.session.commit()
        except Exception as exc:
            db.session.rollback()
            import logging
            logging.getLogger(__name__).warning(
                "Could not create the unique index on certificate_authorities.serial_number: %s", exc)

    # Migrate certificate_profiles table (created whole by create_all in 2.13.0;
    # columns added later need ALTERs)
    if "certificate_profiles" in inspector.get_table_names():
        columns = {col["name"] for col in inspector.get_columns("certificate_profiles")}
        if "certificate_policies_json" not in columns:  # F3
            db.session.execute(text(
                "ALTER TABLE certificate_profiles ADD COLUMN certificate_policies_json TEXT"
            ))

    # Migrate certificates table
    if "certificates" in inspector.get_table_names():
        columns = {col["name"] for col in inspector.get_columns("certificates")}
        if "requested_by" not in columns:
            db.session.execute(text(
                "ALTER TABLE certificates ADD COLUMN requested_by INTEGER REFERENCES users(id)"
            ))
        if "issued_by" not in columns:
            db.session.execute(text(
                "ALTER TABLE certificates ADD COLUMN issued_by INTEGER REFERENCES users(id)"
            ))
        if "profile_id" not in columns:  # F1
            db.session.execute(text(
                "ALTER TABLE certificates ADD COLUMN profile_id INTEGER REFERENCES certificate_profiles(id)"
            ))
        if "expiry_notified_at" not in columns:  # F10
            db.session.execute(text(
                "ALTER TABLE certificates ADD COLUMN expiry_notified_at DATETIME"
            ))
        if "renewed_from_id" not in columns:  # F9
            db.session.execute(text(
                "ALTER TABLE certificates ADD COLUMN renewed_from_id INTEGER REFERENCES certificates(id)"
            ))
        for name, ddl in (  # F14
            ("issuance_source", "ALTER TABLE certificates ADD COLUMN issuance_source VARCHAR(20)"),
            ("acme_account_id", "ALTER TABLE certificates ADD COLUMN acme_account_id INTEGER REFERENCES acme_accounts(id)"),
        ):
            if name not in columns:
                db.session.execute(text(ddl))

    # 3.6.0 (dns-01): wildcard flag on authorizations, retry bookkeeping on
    # challenges. Fresh databases get the columns from create_all().
    for table, entries in (
        ("acme_authorizations", (("wildcard", "ALTER TABLE acme_authorizations ADD COLUMN wildcard BOOLEAN NOT NULL DEFAULT 0"),)),
        ("acme_challenges", (("attempts", "ALTER TABLE acme_challenges ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0"),
                             ("next_attempt_at", "ALTER TABLE acme_challenges ADD COLUMN next_attempt_at DATETIME"))),
    ):
        if table in inspector.get_table_names():
            columns = {col["name"] for col in inspector.get_columns(table)}
            for name, ddl in entries:
                if name not in columns:
                    db.session.execute(text(ddl))

    # Migrate certificate_signing_requests table
    if "certificate_signing_requests" in inspector.get_table_names():
        columns = {col["name"] for col in inspector.get_columns("certificate_signing_requests")}
        if "created_by" not in columns:
            db.session.execute(text(
                "ALTER TABLE certificate_signing_requests ADD COLUMN created_by INTEGER REFERENCES users(id)"
            ))
        if "signed_by" not in columns:
            db.session.execute(text(
                "ALTER TABLE certificate_signing_requests ADD COLUMN signed_by INTEGER REFERENCES users(id)"
            ))
        if "profile_id" not in columns:  # F1
            db.session.execute(text(
                "ALTER TABLE certificate_signing_requests ADD COLUMN profile_id INTEGER REFERENCES certificate_profiles(id)"
            ))

    # Migrate csr_user role to csr_requester
    if "users" in inspector.get_table_names():
        db.session.execute(text(
            "UPDATE users SET role = 'csr_requester' WHERE role = 'csr_user'"
        ))

    db.session.commit()


def _create_default_admin(app):
    from sqlalchemy.exc import IntegrityError
    from .models.user import User

    if User.query.count() != 0:
        return
    password = app.config["ADMIN_PASSWORD"]
    # Reject the insecure default only here, where the seed would actually
    # become the first admin's password (skipped under testing/debug, matching
    # _check_security). Because this runs once — only when no user exists —
    # ADMIN_PASSWORD can be dropped from .env after the first admin is created.
    if (password == Config._INSECURE_ADMIN_PASSWORD
            and not app.config.get("TESTING") and not app.debug):
        print("FATAL: creating the initial admin, but ADMIN_PASSWORD is the "
              "insecure default 'admin'. Set a strong ADMIN_PASSWORD.", file=sys.stderr)
        sys.exit(1)
    admin = User(username=app.config["ADMIN_USERNAME"], role="admin")
    admin.set_password(password)
    # The ADMIN_PASSWORD env is a bootstrap seed — force a change on first login
    # so it cannot silently become the permanent admin password.
    admin.must_change_password = True
    db.session.add(admin)
    try:
        db.session.commit()
    except IntegrityError:
        # D5: another gunicorn worker seeded the admin concurrently — the unique
        # username constraint makes the race safe; just roll back. (ADMIN_PASSWORD
        # only seeds the first boot; rotate it via the UI afterwards.)
        db.session.rollback()
