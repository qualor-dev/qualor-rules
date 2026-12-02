import os
from django.conf import settings as django_settings
from flask import Flask, current_app
from werkzeug.debug import DebuggedApplication
from werkzeug.serving import run_simple


# --- Flask app.run(debug=True), app.debug = True, app.config["DEBUG"] = True: unsafe forms ---


def flask_run_and_debug_unsafe():
    app = Flask(__name__)
    # ruleid: python.debug-enabled
    app.run(debug=True)
    # ruleid: python.debug-enabled
    app.run(host="127.0.0.1", port=5000, debug=True)
    # ruleid: python.debug-enabled
    app.run(use_debugger=True)
    # ruleid: python.debug-enabled
    app.debug = True

    # Inline Flask().run(debug=True).
    # ruleid: python.debug-enabled
    Flask(__name__).run(debug=True)
    # ruleid: python.debug-enabled
    Flask(__name__).run(use_debugger=True)

    # Flask config forms.
    # ruleid: python.debug-enabled
    app.config["DEBUG"] = True
    # ruleid: python.debug-enabled
    app.config.update(DEBUG=True)
    # ruleid: python.debug-enabled
    app.config.update({"DEBUG": True})
    # ruleid: python.debug-enabled
    app.config.from_mapping(DEBUG=True)
    # ruleid: python.debug-enabled
    app.config.from_mapping({"DEBUG": True})
    # ruleid: python.debug-enabled
    app.config.setdefault("DEBUG", True)

    return app


def flask_typed_and_current_app_unsafe(webapp: Flask):
    # ruleid: python.debug-enabled
    webapp.run(debug=True)
    # ruleid: python.debug-enabled
    webapp.debug = True
    # ruleid: python.debug-enabled
    current_app.debug = True
    # ruleid: python.debug-enabled
    current_app.config["DEBUG"] = True
    # ruleid: python.debug-enabled
    current_app.config.update(DEBUG=True)
    # ruleid: python.debug-enabled
    current_app.config.update({"DEBUG": True})
    # ruleid: python.debug-enabled
    current_app.config.from_mapping(DEBUG=True)
    # ruleid: python.debug-enabled
    current_app.config.from_mapping({"DEBUG": True})
    # ruleid: python.debug-enabled
    current_app.config.setdefault("DEBUG", True)


def flask_typed_param_named_app_unsafe(app: Flask):
    # Typed `app: Flask` parameter is still reported even though untyped `app` params are excluded.
    # ruleid: python.debug-enabled
    app.run(debug=True)
    # ruleid: python.debug-enabled
    app.config["DEBUG"] = True


def flask_imported_app_unsafe():
    from .factory import app

    # ruleid: python.debug-enabled
    app.run(debug=True)
    # ruleid: python.debug-enabled
    app.run(use_debugger=True)
    # ruleid: python.debug-enabled
    app.debug = True
    # ruleid: python.debug-enabled
    app.config["DEBUG"] = True
    # ruleid: python.debug-enabled
    app.config.update(DEBUG=True)
    # ruleid: python.debug-enabled
    app.config.update({"DEBUG": True})
    # ruleid: python.debug-enabled
    app.config.from_mapping(DEBUG=True)
    # ruleid: python.debug-enabled
    app.config.from_mapping({"DEBUG": True})
    # ruleid: python.debug-enabled
    app.config.setdefault("DEBUG", True)


# --- Werkzeug run_simple(use_debugger=True) and DebuggedApplication: unsafe forms ---


def werkzeug_unsafe(wsgi_app):
    # ruleid: python.debug-enabled
    run_simple("localhost", 8080, wsgi_app, use_debugger=True)
    # ruleid: python.debug-enabled
    run_simple("localhost", 8080, wsgi_app, use_debugger=True, use_evalex=True)
    # ruleid: python.debug-enabled
    wrapped1 = DebuggedApplication(wsgi_app)
    # ruleid: python.debug-enabled
    wrapped2 = DebuggedApplication(wsgi_app, evalex=True)
    return wrapped1, wrapped2


# --- Django settings and Flask config DEBUG = True: unsafe forms ---


def django_settings_attr_unsafe():
    # ruleid: python.debug-enabled
    django_settings.DEBUG = True


class DjangoSettingsInstalledApps:
    INSTALLED_APPS = ["django.contrib.admin"]
    # ruleid: python.debug-enabled
    DEBUG = True


class DjangoSettingsInstalledAppsAfter:
    # ruleid: python.debug-enabled
    DEBUG = True
    INSTALLED_APPS = ["django.contrib.admin"]


class DjangoSettingsMiddleware:
    MIDDLEWARE = ["django.middleware.security.SecurityMiddleware"]
    # ruleid: python.debug-enabled
    DEBUG = True


class DjangoSettingsRootUrlconf:
    ROOT_URLCONF = "myproject.urls"
    # ruleid: python.debug-enabled
    DEBUG = True


class DjangoSettingsDatabases:
    DATABASES = {"default": {"ENGINE": "django.db.backends.sqlite3"}}
    # ruleid: python.debug-enabled
    DEBUG = True


class DjangoSettingsTemplates:
    TEMPLATES = []
    # ruleid: python.debug-enabled
    DEBUG = True


class DjangoSettingsAllowedHosts:
    ALLOWED_HOSTS = ["localhost"]
    # ruleid: python.debug-enabled
    DEBUG = True


class DjangoSettingsSecretKey:
    SECRET_KEY = "change-me"
    # ruleid: python.debug-enabled
    DEBUG = True


class DjangoSettingsWsgi:
    WSGI_APPLICATION = "myproject.wsgi.application"
    # ruleid: python.debug-enabled
    DEBUG = True


class DjangoSettingsStaticUrl:
    STATIC_URL = "/static/"
    # ruleid: python.debug-enabled
    DEBUG = True


class FlaskConfigClass:
    SQLALCHEMY_DATABASE_URI = "sqlite:///app.db"
    # ruleid: python.debug-enabled
    DEBUG = True


class Config:
    # ruleid: python.debug-enabled
    DEBUG = True


class DevelopmentConfig(Config):
    # ruleid: python.debug-enabled
    DEBUG = True


class TestingConfig:
    # ruleid: python.debug-enabled
    DEBUG = True


class CustomSubConfig(Config):
    # ruleid: python.debug-enabled
    DEBUG = True


# --- Safe forms (ok:) ---


def flask_safe():
    app = Flask(__name__)
    # ok: python.debug-enabled
    app.run()
    # ok: python.debug-enabled
    app.run(debug=False)
    # ok: python.debug-enabled
    app.run(debug=os.getenv("FLASK_DEBUG") == "1")
    # ok: python.debug-enabled
    app.run(use_debugger=False)
    # ok: python.debug-enabled
    app.debug = False
    # ok: python.debug-enabled
    app.debug = bool(os.environ.get("DEBUG"))
    # ok: python.debug-enabled
    app.config["DEBUG"] = False
    # ok: python.debug-enabled
    app.config["DEBUG"] = os.environ.get("DEBUG") == "true"
    # ok: python.debug-enabled
    app.config.update(DEBUG=False)
    # ok: python.debug-enabled
    app.config.from_mapping({"DEBUG": False})
    return app


def werkzeug_safe(wsgi_app):
    # ok: python.debug-enabled
    run_simple("localhost", 8080, wsgi_app)
    # ok: python.debug-enabled
    run_simple("localhost", 8080, wsgi_app, use_debugger=False)
    # ok: python.debug-enabled
    run_simple("localhost", 8080, wsgi_app, use_debugger=os.getenv("DEBUG") == "1")


class SafeDjangoSettings:
    INSTALLED_APPS = ["django.contrib.admin"]
    # ok: python.debug-enabled
    DEBUG = False


class EnvDjangoSettings:
    INSTALLED_APPS = ["django.contrib.admin"]
    # ok: python.debug-enabled
    DEBUG = os.getenv("DJANGO_DEBUG", "false").lower() == "true"


class SafeFlaskConfig:
    SECRET_KEY = "prod-key"
    # ok: python.debug-enabled
    DEBUG = False


class GenericHelperModule:
    # Bare DEBUG = True outside Django settings or Flask config contexts must not fire.
    TIMEOUT = 30
    # ok: python.debug-enabled
    DEBUG = True
    TIMEOUT_AFTER = 60


class BaseFlags:
    pass


class CustomFeatureFlags(BaseFlags):
    # Inheriting a non-Config base class must not match the Flask *Config branch.
    # ok: python.debug-enabled
    DEBUG = True


def local_debug_flag():
    SECRET_KEY = "not-a-settings-module"
    # Local variable inside a function is not a settings constant.
    # ok: python.debug-enabled
    DEBUG = True
    return SECRET_KEY, DEBUG


class MethodInsideConfig(Config):
    def helper(self):
        # ok: python.debug-enabled
        DEBUG = True
        return DEBUG


class CustomRunner:
    def __init__(self):
        self.debug = False
        self.config = {}

    def run(self, debug=False, use_debugger=False):
        return debug or use_debugger

    def configure(self):
        # Non-Flask self.config must not be flagged.
        # ok: python.debug-enabled
        self.config["DEBUG"] = True
        # ok: python.debug-enabled
        self.config.update(DEBUG=True)
        # ok: python.debug-enabled
        self.config.update({"DEBUG": True})
        # ok: python.debug-enabled
        self.config.setdefault("DEBUG", True)


class MappingConfig:
    def from_mapping(self, *args, **kwargs):
        return args, kwargs


class NonFlaskService:
    def __init__(self):
        self.config = MappingConfig()

    def configure(self):
        # ok: python.debug-enabled
        self.config.from_mapping(DEBUG=True)
        # ok: python.debug-enabled
        self.config.from_mapping({"DEBUG": True})


def untyped_app_param_safe(app):
    # Untyped parameter named `app` is not assumed to be a Flask app.
    # ok: python.debug-enabled
    app.run(debug=True)
    # ok: python.debug-enabled
    app.debug = True
    # ok: python.debug-enabled
    app.config["DEBUG"] = True


def lookalike_safe():
    runner = CustomRunner()
    # ok: python.debug-enabled
    runner.run(debug=True)
    # ok: python.debug-enabled
    runner.run(use_debugger=True)
    # ok: python.debug-enabled
    runner.debug = True
    # ok: python.debug-enabled
    runner.config["DEBUG"] = True

    # Local `app` assigned a non-Flask object is not flagged.
    app = CustomRunner()
    # ok: python.debug-enabled
    app.run(debug=True)
    # ok: python.debug-enabled
    app.debug = True
    # ok: python.debug-enabled
    app.config["DEBUG"] = True


# --- Known limits ---


def limits(wsgi_app):
    app = Flask(__name__)
    run_opts = {"debug": True}
    # Options unpacked via **kwargs are not read.
    # todoruleid: python.debug-enabled
    app.run(**run_opts)

    cfg = {"DEBUG": True}
    # todoruleid: python.debug-enabled
    app.config.update(**cfg)

    wz_opts = {"use_debugger": True}
    # todoruleid: python.debug-enabled
    run_simple("localhost", 8080, wsgi_app, **wz_opts)
    return app
