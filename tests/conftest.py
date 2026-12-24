"""Every run gets a cache folder of its own, so results saved by an earlier version of the code are never used."""
import contextlib
import os
import sys
import tempfile

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from recompadre import zword  # noqa: E402
from recompadre.util import Fail  # noqa: E402

os.environ.setdefault("ZIG_GLOBAL_CACHE_DIR", os.path.join(tempfile.gettempdir(), "recompadre-zig"))      # the compiler takes minutes to build its own libraries. Tests that move the user's folder must not make it start again


@pytest.fixture(scope="session", autouse=True)
def own_cache(tmp_path_factory):
    with pytest.MonkeyPatch.context() as m:
        with contextlib.suppress(Fail):
            m.setenv("RECOMPADRE_ZWORD", zword.find())
        m.setenv("LOCALAPPDATA" if os.name == "nt" else "XDG_CACHE_HOME", str(tmp_path_factory.mktemp("home")))
        yield
