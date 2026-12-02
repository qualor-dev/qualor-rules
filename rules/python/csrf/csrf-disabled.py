import os
from django.http import HttpResponse
from django.utils.decorators import method_decorator
from django.views import View
from django.views.decorators import csrf as django_csrf
from django.views.decorators.csrf import (
    csrf_exempt,
    csrf_exempt as no_csrf,
    csrf_protect,
    ensure_csrf_cookie,
    requires_csrf_token,
)
from django.views.decorators.http import require_POST
from flask import Blueprint, Flask, request
from flask_wtf import CSRFProtect as TopCSRFProtect, FlaskForm
from flask_wtf.csrf import CSRFProtect
from wtforms import Form, StringField
from wtforms.meta import DefaultMeta

from .other_extensions import auth, limiter, protector as imported_protector


# --- Django csrf_exempt: unsafe forms ---


# ruleid: python.csrf-disabled
@csrf_exempt
def django_webhook(request):
    return HttpResponse("ok")


# ruleid: python.csrf-disabled
@csrf_exempt
async def django_async_webhook(request):
    return HttpResponse("ok")


@require_POST
# ruleid: python.csrf-disabled
@csrf_exempt
def django_stacked_after(request):
    return HttpResponse("ok")


# ruleid: python.csrf-disabled
@csrf_exempt
@require_POST
def django_stacked_before(request):
    return HttpResponse("ok")


# ruleid: python.csrf-disabled
@django_csrf.csrf_exempt
def django_module_qualified(request):
    return HttpResponse("ok")


# ruleid: python.csrf-disabled
@no_csrf
def django_aliased_exempt(request):
    return HttpResponse("ok")


class HookView(View):
    def post(self, request):
        return HttpResponse("ok")


def django_call_forms():
    def raw_handler(request):
        return HttpResponse("ok")

    # ruleid: python.csrf-disabled
    wrapped1 = csrf_exempt(raw_handler)
    # ruleid: python.csrf-disabled
    wrapped2 = csrf_exempt(HookView.as_view())
    # ruleid: python.csrf-disabled
    wrapped3 = django_csrf.csrf_exempt(HookView.as_view())
    # ruleid: python.csrf-disabled
    wrapped4 = no_csrf(raw_handler)
    return wrapped1, wrapped2, wrapped3, wrapped4


# ruleid: python.csrf-disabled
@method_decorator(csrf_exempt, name="dispatch")
class ExemptClassView(View):
    def post(self, request):
        return HttpResponse("ok")


# ruleid: python.csrf-disabled
@method_decorator([require_POST, csrf_exempt], name="dispatch")
class ExemptListClassView(View):
    def post(self, request):
        return HttpResponse("ok")


# ruleid: python.csrf-disabled
@method_decorator((django_csrf.csrf_exempt,), name="dispatch")
class ExemptTupleClassView(View):
    def post(self, request):
        return HttpResponse("ok")


class ExemptDispatchView(View):
    # ruleid: python.csrf-disabled
    @method_decorator(csrf_exempt)
    def dispatch(self, *args, **kwargs):
        return super().dispatch(*args, **kwargs)


# --- Flask-WTF WTF_CSRF_ENABLED = False: unsafe forms ---


class DevConfig:
    # ruleid: python.csrf-disabled
    WTF_CSRF_ENABLED = False


# ruleid: python.csrf-disabled
WTF_CSRF_ENABLED = False


def flask_wtf_config_unsafe():
    app1 = Flask(__name__)
    # ruleid: python.csrf-disabled
    app1.config["WTF_CSRF_ENABLED"] = False

    app2 = Flask(__name__)
    # ruleid: python.csrf-disabled
    app2.config.update(WTF_CSRF_ENABLED=False)

    app3 = Flask(__name__)
    # ruleid: python.csrf-disabled
    app3.config.update({"WTF_CSRF_ENABLED": False})

    app4 = Flask(__name__)
    # ruleid: python.csrf-disabled
    app4.config.from_mapping(WTF_CSRF_ENABLED=False)

    app5 = Flask(__name__)
    # ruleid: python.csrf-disabled
    app5.config.from_mapping({"WTF_CSRF_ENABLED": False})

    app6 = Flask(__name__)
    # ruleid: python.csrf-disabled
    app6.config.setdefault("WTF_CSRF_ENABLED", False)

    return app1, app2, app3, app4, app5, app6


# --- WTForms / Flask-WTF Meta and meta={"csrf": False}: unsafe forms ---


class UnprotectedFlaskForm(FlaskForm):
    name = StringField("Name")

    class Meta:
        # ruleid: python.csrf-disabled
        csrf = False


class UnprotectedWTForm(Form):
    name = StringField("Name")

    class Meta:
        # ruleid: python.csrf-disabled
        csrf = False


class NoCsrfMeta(DefaultMeta):
    # ruleid: python.csrf-disabled
    csrf = False


class NormalForm(FlaskForm):
    name = StringField("Name")


def wtforms_meta_unsafe():
    # ruleid: python.csrf-disabled
    f1 = NormalForm(request.form, meta={"csrf": False})
    # ruleid: python.csrf-disabled
    f2 = NormalForm(meta=dict(csrf=False))

    meta_dict = {"csrf": False}
    # ruleid: python.csrf-disabled
    f3 = NormalForm(request.form, meta=meta_dict)

    meta_kw = dict(csrf=False)
    # ruleid: python.csrf-disabled
    f4 = NormalForm(meta=meta_kw)

    return f1, f2, f3, f4


# --- Flask-WTF csrf.exempt: unsafe forms ---


flask_app = Flask(__name__)
app_csrf = CSRFProtect(flask_app)
api_bp = Blueprint("api", __name__)


@flask_app.route("/hook", methods=["POST"])
# ruleid: python.csrf-disabled
@app_csrf.exempt
def flask_hook():
    return "ok"


# ruleid: python.csrf-disabled
app_csrf.exempt(api_bp)


def flask_factory_exempt():
    app = Flask(__name__)
    guard = CSRFProtect()
    guard.init_app(app)
    bp = Blueprint("hooks", __name__)

    @app.route("/factory-hook", methods=["POST"])
    # ruleid: python.csrf-disabled
    @guard.exempt
    def factory_hook():
        return "ok"

    # ruleid: python.csrf-disabled
    guard.exempt(bp)

    top_guard = TopCSRFProtect(app)
    top_bp = Blueprint("top_hooks", __name__)

    @app.route("/top-hook", methods=["POST"])
    # ruleid: python.csrf-disabled
    @top_guard.exempt
    def top_hook():
        return "ok"

    # ruleid: python.csrf-disabled
    top_guard.exempt(top_bp)

    return app


def typed_csrf_exempt(csrf_ext: CSRFProtect, bp: Blueprint):
    # ruleid: python.csrf-disabled
    csrf_ext.exempt(bp)


def typed_top_csrf_exempt(csrf_ext: TopCSRFProtect, bp: Blueprint):
    # ruleid: python.csrf-disabled
    csrf_ext.exempt(bp)


def imported_csrf_exempt():
    from .extensions import csrf, csrf_protect, csrf_protection

    app = Flask(__name__)
    ext_bp = Blueprint("ext", __name__)

    @app.route("/ext1", methods=["POST"])
    # ruleid: python.csrf-disabled
    @csrf.exempt
    def ext1():
        return "ok"

    # ruleid: python.csrf-disabled
    csrf.exempt(ext_bp)

    @app.route("/ext2", methods=["POST"])
    # ruleid: python.csrf-disabled
    @csrf_protect.exempt
    def ext2():
        return "ok"

    # ruleid: python.csrf-disabled
    csrf_protect.exempt(ext_bp)

    @app.route("/ext3", methods=["POST"])
    # ruleid: python.csrf-disabled
    @csrf_protection.exempt
    def ext3():
        return "ok"

    # ruleid: python.csrf-disabled
    csrf_protection.exempt(ext_bp)

    return app


# --- Safe forms (ok:) ---


# ok: python.csrf-disabled
@csrf_protect
def django_protected(request):
    return HttpResponse("ok")


# ok: python.csrf-disabled
@ensure_csrf_cookie
def django_cookie(request):
    return HttpResponse("ok")


# ok: python.csrf-disabled
@requires_csrf_token
def django_token(request):
    return HttpResponse("ok")


# ok: python.csrf-disabled
def django_default_view(request):
    return HttpResponse("ok")


MIDDLEWARE = [
    # ok: python.csrf-disabled
    "django.middleware.csrf.CsrfViewMiddleware",
]


class ProdConfig:
    # ok: python.csrf-disabled
    WTF_CSRF_ENABLED = True


def flask_wtf_safe():
    app = Flask(__name__)
    # ok: python.csrf-disabled
    app.config["WTF_CSRF_ENABLED"] = True
    # ok: python.csrf-disabled
    app.config.update(WTF_CSRF_ENABLED=True)
    # ok: python.csrf-disabled
    app.config.from_mapping({"WTF_CSRF_ENABLED": True})
    # ok: python.csrf-disabled
    app.config["WTF_CSRF_ENABLED"] = os.environ.get("CSRF_ON") == "1"
    # ok: python.csrf-disabled
    CSRFProtect(app)
    return app


class ProtectedFlaskForm(FlaskForm):
    name = StringField("Name")

    class Meta:
        # ok: python.csrf-disabled
        csrf = True


class TimedFlaskForm(FlaskForm):
    name = StringField("Name")

    class Meta:
        # ok: python.csrf-disabled
        csrf_time_limit = 3600


def wtforms_meta_safe(csrf_flag):
    # ok: python.csrf-disabled
    f1 = NormalForm(request.form)
    # ok: python.csrf-disabled
    f2 = NormalForm(request.form, meta={"csrf": True})
    # ok: python.csrf-disabled
    f3 = NormalForm(meta=dict(csrf=True))
    # ok: python.csrf-disabled
    f4 = NormalForm(meta={"csrf": csrf_flag})
    # Local meta reassigned to safe {"csrf": True} before form creation.
    reassigned_dict = {"csrf": False}
    reassigned_dict = {"csrf": True}
    # ok: python.csrf-disabled
    f5 = NormalForm(meta=reassigned_dict)
    reassigned_kw = dict(csrf=False)
    reassigned_kw = dict(csrf=True)
    # ok: python.csrf-disabled
    f6 = NormalForm(meta=reassigned_kw)
    return f1, f2, f3, f4, f5, f6


def django_comparison_safe(decorator):
    # Identity and equality checks referencing csrf_exempt do not disable CSRF.
    # ok: python.csrf-disabled
    a = decorator is csrf_exempt
    # ok: python.csrf-disabled
    b = decorator is not csrf_exempt
    # ok: python.csrf-disabled
    c = decorator == csrf_exempt
    # ok: python.csrf-disabled
    d = decorator != csrf_exempt
    return a, b, c, d


class NonFormFlags:
    # ok: python.csrf-disabled
    csrf = False


class TaxRule:
    def exempt(self, item):
        return item


def local_exempt(fn):
    return fn


def non_csrf_exempt_safe():
    app = Flask(__name__)
    bp = Blueprint("public", __name__)

    @app.route("/health")
    # ok: python.csrf-disabled
    @limiter.exempt
    def health():
        return "ok"

    # ok: python.csrf-disabled
    limiter.exempt(bp)

    @app.route("/public")
    # ok: python.csrf-disabled
    @auth.exempt
    def public():
        return "ok"

    @app.route("/local")
    # ok: python.csrf-disabled
    @local_exempt
    def local():
        return "ok"

    tax = TaxRule()
    # ok: python.csrf-disabled
    tax.exempt("shipping")

    # Local variables shadowing `csrf` / `app_csrf` with a non-CSRFProtect object are not flagged.
    csrf = TaxRule()
    # ok: python.csrf-disabled
    csrf.exempt("shipping")

    csrf_protect = TaxRule()
    # ok: python.csrf-disabled
    csrf_protect.exempt("shipping")

    csrf_protection = TaxRule()
    # ok: python.csrf-disabled
    csrf_protection.exempt("shipping")

    app_csrf = TaxRule()
    # ok: python.csrf-disabled
    app_csrf.exempt("shipping")

    return app


# --- Known limits ---


def limits():
    app = Flask(__name__)
    cfg = {"WTF_CSRF_ENABLED": False}
    # Options unpacked via **kwargs are not followed.
    # todoruleid: python.csrf-disabled
    app.config.update(**cfg)

    form_kwargs = {"meta": {"csrf": False}}
    # todoruleid: python.csrf-disabled
    f = NormalForm(**form_kwargs)

    # A CSRFProtect instance imported under a non-csrf name is not recognised.
    bp = Blueprint("other", __name__)
    # todoruleid: python.csrf-disabled
    imported_protector.exempt(bp)

    return app, f
