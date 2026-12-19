from django.db import migrations


def seed(apps, schema_editor):
    User = apps.get_model("users", "User")
    User.objects.create(username="alice", password="correct-horse", role="user")
    User.objects.create(username="admin", password="s3cret-admin-pw", role="admin")


class Migration(migrations.Migration):
    dependencies = [("users", "0001_initial")]
    operations = [migrations.RunPython(seed, migrations.RunPython.noop)]
