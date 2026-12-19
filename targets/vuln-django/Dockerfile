FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp DJANGO_SETTINGS_MODULE=pp_settings
WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN printf '%s\n' 'from vuln_django.settings import *' 'DATABASES = {**DATABASES, "default": {**DATABASES.get("default", {}), "ENGINE": "django.db.backends.sqlite3", "NAME": "/tmp/db.sqlite3"}}' 'ALLOWED_HOSTS = ["*"]' 'DEBUG = False' > pp_settings.py
USER 65534:65534
EXPOSE 8000
CMD ["sh", "-c", "python manage.py migrate --noinput && exec python manage.py runserver 0.0.0.0:8000 --noreload"]
