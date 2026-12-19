# DELIBERATELY VULNERABLE demo target. Do not deploy. Used only inside the sandbox.
import json
import os

from django.db import connection
from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt


@csrf_exempt
def search(request):
    """GET /api/users/search/?username=...: the parameter is concatenated into raw SQL."""
    username = request.GET.get("username", "")
    with connection.cursor() as cursor:
        cursor.execute("SELECT id, username, role FROM users_user WHERE username = '" + username + "'")
        rows = cursor.fetchall()
    return JsonResponse({"users": rows})


@csrf_exempt
def ping(request):
    """POST /api/ping/ {"host": "..."}: the host is interpolated into a shell command."""
    host = "localhost"
    if request.body:
        try:
            host = json.loads(request.body).get("host", host)
        except (ValueError, AttributeError):
            host = request.POST.get("host", host)
    output = os.popen("echo pinging " + host).read()
    return JsonResponse({"output": output})
