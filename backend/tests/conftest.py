import os
import sys
import tempfile
from pathlib import Path

_APP_DIR = str(Path(__file__).resolve().parent.parent / "app")
if _APP_DIR not in sys.path:
    sys.path.insert(0, _APP_DIR)

_TEST_TMP = Path(tempfile.mkdtemp(prefix="bunkerm-tests-"))
os.environ.setdefault("ENV", "development")
os.environ.setdefault("API_KEY_FILE", str(_TEST_TMP / ".api_key"))
os.environ.setdefault("MOSQUITTO_BACKUP_DIR", str(_TEST_TMP / "mosquitto_backups"))
os.environ.setdefault("DYNSEC_BACKUP_DIR", str(_TEST_TMP / "dynsec_backups"))
os.environ.setdefault("MOSQUITTO_CONF_PATH", str(_TEST_TMP / "mosquitto.conf"))
os.environ.setdefault("DYNSEC_JSON_PATH", str(_TEST_TMP / "dynamic-security.json"))
os.environ.setdefault("HISTORY_DB_PATH", str(_TEST_TMP / "history.db"))
os.environ.setdefault("BROKER_LOG_PATH", str(_TEST_TMP / "mosquitto.log"))
os.environ.setdefault("CLIENT_LOG_PATH", str(_TEST_TMP / "api_activity.log"))
