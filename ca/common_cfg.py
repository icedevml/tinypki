import os
from urllib.parse import quote


def db_url() -> str:
    host = os.environ.get("STEPCA_DB_HOST", "db")
    port = os.environ.get("STEPCA_DB_PORT", "5432")
    user = os.environ.get("STEPCA_DB_USER", "stepca")
    name = os.environ.get("STEPCA_DB_NAME", "stepca")

    with open(os.environ["STEPCA_DB_PASSWORD_FILE"], "r") as f:
        password = f.read().strip()

    return f"postgresql://{quote(user, safe='')}:{quote(password, safe='')}@{host}:{port}/{name}"


def cfg_patch_db(config: dict):
    # force to use PostgreSQL instead of the default badgerv2
    config["db"] = {
        "type": "postgresql",
        "dataSource": db_url(),
        "database": os.environ.get("STEPCA_DB_NAME", "stepca"),
        "badgerFileLoadingMode": ""
    }

    return config


def cfg_patch_remote_admin(config: dict):
    # re-enable remote management to force migration of the default
    # provisioners from the ca.json config to the database
    if "authority" not in config:
        config["authority"] = {}

    config["authority"]["enableAdmin"] = True
    return config
