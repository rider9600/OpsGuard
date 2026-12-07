import pytest

from opsguard.checks import cgroup, system
from opsguard.config import Config, load_config, make_target


@pytest.mark.parametrize(("value", "status"), [(84.999, "healthy"), (85, "finding"), (85.01, "finding")])
def test_inclusive_threshold(value, status):
    assert system.threshold("system.cpu", value, 85, {}, "Inspect processes").status == status


@pytest.mark.parametrize("config", [
    "timeout = nan", "tail_bytes = 2", "disk_paths = 'one'", "unknown = true",
    "[thresholds]\ncpu_percent = 101", "[thresholds]\nmemory_percent = true",
    "[[targets]]\nhost = 'localhost'\nport = 0", "history_dir = ''", "targets = 2",
])
def test_config_validation(tmp_path, config):
    path = tmp_path / "config.toml"
    path.write_text(config, encoding="utf-8")
    with pytest.raises(ValueError):
        load_config(path)


def test_config_paths_are_relative_to_file(tmp_path):
    path = tmp_path / "config.toml"
    path.write_text('disk_paths = ["data"]\nlog_files = ["app.log"]\nhistory_dir = "history"\n'
                    '[[targets]]\nhost = "::1"\nport = 80\nurl = "http://[::1]/health"\n',
                    encoding="utf-8")
    config = load_config(path)
    assert config.disk_paths == (str(tmp_path / "data"),)
    assert config.log_files == (tmp_path / "app.log",)
    assert config.history_dir == tmp_path / "history"
    assert config.targets[0].host == "::1"


@pytest.mark.parametrize("url", ["ftp://localhost", "http://user:pass@localhost", "http://localhost:0",
                                 "http://localhost/a b", "http://localhost/a#fragment",
                                 "http://localhost:", "http://[::1", "http://localhost:65536"])
def test_rejects_invalid_urls(url):
    with pytest.raises(ValueError):
        make_target("localhost", 80, url)


def test_disk_permission_error_is_unavailable(monkeypatch):
    def denied(_path):
        raise PermissionError

    monkeypatch.setattr(system.psutil, "disk_usage", denied)
    rows = system.system_checks(Config(disk_paths=("restricted",)), cpu_interval=0.02)
    disk = next(row for row in rows if row.check_id == "system.disk.1")
    assert disk.status == "unavailable"
    assert disk.evidence["exception"] == "PermissionError"


def test_cgroup_samples_from_v2_files(tmp_path):
    (tmp_path / "cpu.max").write_text("50000 100000\n")
    (tmp_path / "cpu.stat").write_text("usage_usec 1234\nuser_usec 1000\n")
    (tmp_path / "memory.max").write_text("134217728\n")
    (tmp_path / "memory.current").write_text("16777216\n")
    assert cgroup.cpu_sample(tmp_path)[:2] == (1234, 0.5)
    assert cgroup.memory_sample(tmp_path) == (16777216, 134217728)
    (tmp_path / "cpu.max").write_text("max 100000\n")
    assert cgroup.cpu_sample(tmp_path) is None
