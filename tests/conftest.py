import os
from pathlib import Path
from tempfile import TemporaryDirectory

# Configure the engine before importing the application.
test_directory = TemporaryDirectory(prefix=".sentinel-test-", dir=Path.cwd(), ignore_cleanup_errors=True)
os.environ["DATABASE_URL"] = "sqlite:///" + (Path(test_directory.name) / "test.sqlite").as_posix()
os.environ["APP_ORIGIN"] = "http://localhost:5173"
os.environ["SECURE_COOKIES"] = "false"
os.environ["DEV_EMAIL"] = "true"
os.environ["INITIAL_ADMIN_PASSWORD"] = ""


def pytest_sessionfinish():
    from sentinel.db import engine

    engine.dispose()
    test_directory.cleanup()
