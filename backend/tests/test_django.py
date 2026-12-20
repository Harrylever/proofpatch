"""Django: URLconf routes, request input and risky calls map into the same Python paths."""
from pathlib import Path

import pytest

from proofpatch.detect import detect
from proofpatch.ingest import collect_files
from proofpatch.mapper import map_repo
from proofpatch.pymapper import map_python, python_routes
from proofpatch.sandbox import (
    SandboxError,
    _django_settings,
    default_dockerfile,
    detect_spec,
)

TARGET = Path(__file__).resolve().parents[2] / "targets" / "vuln-django"


def found(files):
    return {(p.method, p.route, p.sink.kind, p.sink.tainted) for p in map_python(files)}


def test_django_function_views_includes_and_regex_routes():
    files = {
        "proj/urls.py": b"from django.urls import path, re_path, include\nfrom . import views\n"
                        b"urlpatterns = [\n    path('users/<int:id>/', views.detail),\n"
                        b"    path('api/', include('app.api_urls')),\n"
                        b"    re_path(r'^run/(?P<cmd>[^/]+)/$', views.run_cmd),\n]\n",
        "proj/views.py": b"import os\nfrom django.http import HttpResponse\n"
                         b"def detail(request, id):\n    return HttpResponse(request.GET.get('q'))\n"
                         b"def run_cmd(request, cmd):\n    return HttpResponse(os.system(cmd))\n",
        "app/api_urls.py": b"from django.urls import path\nfrom .views import search\n"
                           b"urlpatterns = [path('search/', search)]\n",
        "app/views.py": b"import sqlite3\nfrom django.http import HttpResponse\n"
                        b"def search(request):\n"
                        b"    return HttpResponse(sqlite3.connect(':memory:').execute('SELECT ' + request.GET['q']))\n",
    }
    got = found(files)
    assert ("ANY", "/api/search/", "sql", True) in got    # include() prefix, trailing slash kept
    assert ("ANY", "/run/<cmd>/", "shell", True) in got   # re_path named group is user input; `/$` kept
    assert not any(r == "/users/<int:id>/" for _, r, _, _ in got)  # <int:> is coerced: no input in the view
    assert sorted(r.full_path for r in python_routes(files)) == ["/api/search/", "/run/<cmd>/", "/users/<int:id>/"]


def test_django_class_based_views_and_method_maps():
    files = {
        "urls.py": b"from django.urls import path\nfrom .views import ItemView, RawView\n"
                   b"urlpatterns = [path('items/', ItemView.as_view()), "
                   b"path('raw/', RawView.as_view({'get': 'list', 'post': 'create'}))]\n",
        "views.py": b"import os\nfrom django.http import HttpResponse\nfrom django.views import View\n"
                    b"class ItemView(View):\n"
                    b"    def get(self, request):\n        return HttpResponse(os.system(request.GET['c']))\n"
                    b"    def post(self, request):\n        return HttpResponse('ok')\n"
                    b"class RawView(View):\n"
                    b"    def list(self, request):\n        return HttpResponse(os.system(request.POST['c']))\n"
                    b"    def create(self, request):\n        return HttpResponse('ok')\n",
    }
    got = found(files)
    assert ("GET", "/items/", "shell", True) in got
    assert ("GET", "/raw/", "shell", True) in got      # as_view({'get': 'list', ...}) maps GET to list()
    assert not any(m == "POST" and r in {"/items/", "/raw/"} for m, r, _, _ in got)  # post()/create() do nothing risky


def test_django_drf_viewset_router_and_api_view():
    files = {
        "proj/urls.py": b"from django.urls import path, include\nfrom app.routes import router\n"
                        b"urlpatterns = [path('api/', include(router.urls))]\n",
        "app/routes.py": b"from rest_framework.routers import DefaultRouter\nfrom .views import UserViewSet\n"
                         b"router = DefaultRouter()\nrouter.register(r'users', UserViewSet)\n",
        "app/views.py": b"import os\nfrom rest_framework import viewsets\nfrom rest_framework.decorators import api_view\n"
                        b"from django.db import connection\n"
                        b"class UserViewSet(viewsets.ViewSet):\n"
                        b"    def list(self, request):\n"
                        b"        return connection.cursor().execute('SELECT ' + request.query_params.get('q'))\n"
                        b"    def destroy(self, request, pk):\n        return os.system('rm ' + pk)\n"
                        b"@api_view(['GET', 'POST'])\ndef ping(request):\n    return os.system(request.data['c'])\n",
    }
    got = found(files)
    assert ("GET", "/api/users/", "sql", True) in got
    assert ("DELETE", "/api/users/<pk>/", "shell", True) in got  # <pk> from the router is user input
    assert ("GET", "/api/users/<pk>/", "sql", False) not in got  # retrieve() is not defined


def test_django_sinks_raw_extra_and_os_popen():
    src = b"import os\nfrom django.http import HttpResponse\n" \
          b"def q(request):\n    a = request.POST['a']\n" \
          b"    User.objects.raw('SELECT * FROM u WHERE n = ' + a)\n" \
          b"    User.objects.extra(where=['n = ' + a])\n" \
          b"    os.popen('echo ' + a)\n    return HttpResponse('ok')\n"
    got = {(p.sink.kind, p.sink.call, p.sink.tainted) for p in map_python({
        "urls.py": b"from django.urls import path\nfrom .views import q\nurlpatterns = [path('q/', q)]\n",
        "views.py": src})}
    assert ("sql", "User.objects.raw", True) in got
    assert ("sql", "User.objects.extra", True) in got
    assert ("shell", "os.popen", True) in got


def test_vuln_django_target_is_detected_and_mapped():
    d = detect(TARGET)
    assert d["supported"] and [(a["framework"], a["language"], a["support"]) for a in d["apps"]] == [("Django", "Python", "full")]
    ing = collect_files(TARGET, 200)
    got = {(p.method, p.route, p.sink.kind, p.sink.tainted, p.lang) for p in map_repo(ing.root, ing.files)}
    assert ("ANY", "/api/users/search/", "sql", True, "python") in got
    assert ("ANY", "/api/ping/", "shell", True, "python") in got


def test_django_sandbox_spec_and_dockerfile(tmp_path):
    (tmp_path / "manage.py").write_text("import os\nos.environ.setdefault('DJANGO_SETTINGS_MODULE', 'proj.settings')\n")
    (tmp_path / "requirements.txt").write_text("Django==5.0.*\n")
    (tmp_path / "proj").mkdir()
    (tmp_path / "proj" / "__init__.py").write_text("")
    (tmp_path / "proj" / "settings.py").write_text("SECRET_KEY = 'x'\nDATABASES = {}\n")
    spec = detect_spec(tmp_path, lang="python")
    assert (spec.lang, spec.port) == ("python", 8000) and "Django" in spec.notes
    assert "DJANGO_SETTINGS_MODULE" not in spec.env  # a repo's own Dockerfile has no pp_settings
    df = default_dockerfile(tmp_path, "python")
    assert "DJANGO_SETTINGS_MODULE=pp_settings" in df  # only the generated image has the wrapper
    assert "**DATABASES.get" not in df  # a fresh SQLite entry: no OPTIONS left from another backend
    assert "manage.py migrate --noinput" in df and "from proj.settings import *" in df
    assert "/tmp/db.sqlite3" in df  # the read-only root filesystem only allows the database in /tmp
    assert _django_settings(tmp_path, tmp_path / "manage.py") == "proj.settings"


def test_django_project_without_manage_py_says_so(tmp_path):
    (tmp_path / "requirements.txt").write_text("django\n")
    (tmp_path / "views.py").write_text("from django.http import HttpResponse\n")
    with pytest.raises(SandboxError, match="manage.py"):
        detect_spec(tmp_path, lang="python")


def test_django_review_fixes_routes_and_inputs():
    files = {
        "backend/manage.py": b"",
        "backend/proj/urls.py": b"from django.urls import path, include\n"
                                b"urlpatterns = [path('api/', include('users.urls')),\n"
                                b"    path('tenant/<slug:tenant>/', include('users.tenant_urls'))]\n",
        "backend/users/urls.py": b"from django.urls import path\nfrom . import views\n"
                                 b"from users.routes import router as api_router\n"
                                 b"urlpatterns = [path('', views.home), path('q/', views.Q.as_view()),\n"
                                 b"    path('v/', include(api_router.urls))]\n",
        "backend/users/tenant_urls.py": b"from django.urls import path\nfrom . import views\n"
                                        b"urlpatterns = [path('run/', views.run)]\n",
        "backend/users/routes.py": b"from rest_framework.routers import DefaultRouter\nfrom .views import ItemSet\n"
                                   b"router = DefaultRouter()\nrouter.register('items', ItemSet)\n",
        "backend/users/views.py": (
            b"import os\nfrom django.views import View\nfrom django.utils.decorators import method_decorator\n"
            b"from django.views.decorators.csrf import csrf_exempt\nfrom rest_framework import viewsets\n"
            b"from .models import User\n"
            b"def home(request):\n    return os.system(request.GET['cmd'])\n"
            b"def run(request, tenant):\n    return os.system(tenant)\n"
            b"class Q(View):\n    @method_decorator(csrf_exempt)\n    def get(self, request):\n"
            b"        return os.system(self.request.GET['cmd'])\n"
            b"class ItemSet(viewsets.ViewSet):\n    def list(self, request):\n"
            b"        return User.objects.extra(select={'v': request.GET['expr']})\n"),
    }
    got = found(files)
    assert ("ANY", "/api/", "shell", True) in got           # empty child keeps the include's slash; app root
    assert ("GET", "/api/q/", "shell", True) in got         # decorated method + self.request
    assert ("GET", "/api/v/items/", "sql", True) in got     # aliased router import; extra(select=...)
    assert ("ANY", "/tenant/<slug:tenant>/run/", "shell", True) in got  # parent path parameter is input


def test_unresolved_django_pattern_is_reported_with_low_confidence():
    files = {
        "proj/urls.py": b"from django.urls import path\nfrom . import views\n"
                        b"urlpatterns = [path(PREFIX + 'x/', views.detail)]\n",
        "proj/views.py": b"import os\nfrom django.http import HttpResponse\n"
                         b"def detail(request):\n    return HttpResponse(os.system(request.GET.get('q')))\n",
    }
    paths = map_python(files)
    assert paths and "<dynamic>" in paths[0].route
    assert paths[0].discovery_confidence == "low"
    assert "dynamic route path (not a literal)" in paths[0].unresolved
