import os

from flask import Blueprint, Flask, request

app = Flask(__name__)
admin = Blueprint("admin", __name__, url_prefix="/admin")


@app.route("/lookup", methods=["GET", "POST"])
def lookup():
    domain = request.args.get("domain")
    os.system("nslookup " + domain)
    return "ok"


@admin.route("/report/<int:report_id>")
def report(report_id):
    return open(f"/reports/{report_id}.txt").read()


@admin.route("/download/<path:name>")
def download(name):
    return open("/reports/" + name).read()


app.register_blueprint(admin, url_prefix="/v1/admin")
